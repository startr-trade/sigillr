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

// ---- FTR-034: the membership lifecycle ----

mod lifecycle {
    use sigillr_index::{
        EndedHow, EndedOrg, Filters, FormerCursor, HitState, Index, IndexError, MemberCursor,
        OrgEnd, RoleCursor, Scope,
    };
    use sigillr_model::{
        By, IdentityStatus, Kind, Mapping, OpKind, OpSeq, ParkedRecord, Pseudonym, RemovalReason,
        UserId, Value,
    };
    use sigillr_store::Registry;
    use sigillr_testkit::TempRegistry;
    use sigillr_testkit::fixtures::register_request;
    use sigillr_testkit::pg::TestDb;
    use time::{Duration, OffsetDateTime};

    use super::index_on;

    fn uid(s: &str) -> UserId {
        UserId::from_registry(s).expect("user_id")
    }

    /// `y-m-d 12:00 UTC`.
    fn day(y: i32, m: u8, d: u8) -> OffsetDateTime {
        time::Date::from_calendar_date(y, time::Month::try_from(m).expect("month"), d)
            .expect("date")
            .with_hms(12, 0, 0)
            .expect("time")
            .assume_utc()
    }

    struct World {
        _tr: TempRegistry,
        _db: TestDb,
        ix: Index,
        n: usize,
    }

    impl World {
        async fn new() -> World {
            let tr = TempRegistry::new();
            let db = TestDb::new();
            let ix = index_on(&db).await;
            ix.ensure(tr.registry().reader(), tr.registry().head())
                .await
                .expect("ensure");
            World {
                _tr: tr,
                _db: db,
                ix,
                n: 0,
            }
        }

        fn reg(&self) -> &Registry {
            self._tr.registry()
        }

        async fn sync(&self) {
            self.ix
                .apply(self.reg().reader(), self.reg().head())
                .await
                .expect("apply");
        }

        async fn register(&mut self, id: &str, kind: Kind, pseudonym: &str, at: OffsetDateTime) {
            self.n += 1;
            let mut req = register_request(self.n, at);
            req.user_id = uid(id);
            req.kind = kind;
            req.pseudonym = Some(Pseudonym::from_registry(pseudonym).expect("pseudonym"));
            self.reg().register(req, at).expect("register");
            self.sync().await;
        }

        async fn person(&mut self, id: &str, pseudonym: &str) -> UserId {
            self.register(id, Kind::Person, pseudonym, day(2020, 1, 1))
                .await;
            uid(id)
        }

        async fn org(&mut self, id: &str) -> UserId {
            self.register(
                id,
                Kind::Organisation,
                &format!("Org {id}"),
                day(2020, 1, 1),
            )
            .await;
            uid(id)
        }

        /// One op on `org` with `detail`, and the record edited by `edit`.
        async fn op_on(
            &self,
            org: &UserId,
            at: OffsetDateTime,
            kind: &'static str,
            detail: Mapping,
            edit: impl FnOnce(&mut sigillr_model::IdentityRecord) + Send + 'static,
        ) {
            self.reg()
                .commit(org, at, move |e| {
                    let mut r = e.identity().expect("organisation").clone();
                    edit(&mut r);
                    e.put_identity(r)?;
                    e.push_op(OpKind::new_static(kind), By::User, None, detail)?;
                    Ok(())
                })
                .expect("commit");
            self.sync().await;
        }

        async fn add(&self, org: &UserId, m: &UserId, at: OffsetDateTime) {
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            let m = m.clone();
            self.op_on(org, at, "member-add", d, move |r| {
                r.members.push(m);
                r.members.sort();
            })
            .await;
        }

        async fn end(&self, org: &UserId, m: &UserId, kind: &'static str, at: OffsetDateTime) {
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            let m = m.clone();
            self.op_on(org, at, kind, d, move |r| {
                r.members.retain(|x| *x != m);
                r.admins.retain(|x| *x != m);
            })
            .await;
        }

        async fn role(&self, org: &UserId, m: &UserId, admin: bool, at: OffsetDateTime) {
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            d.insert("admin", admin);
            let m = m.clone();
            self.op_on(org, at, "member-role", d, move |r| {
                r.admins.retain(|x| *x != m);
                if admin {
                    r.admins.push(m);
                    r.admins.sort();
                }
            })
            .await;
        }

        async fn batch(&self, org: &UserId, ms: &[&UserId], at: OffsetDateTime) {
            let mut d = Mapping::new();
            d.insert(
                "members",
                Value::Seq(ms.iter().map(|m| Value::from(m.as_str())).collect()),
            );
            d.insert("count", ms.len() as u64);
            let ms: Vec<UserId> = ms.iter().map(|m| (*m).clone()).collect();
            self.op_on(org, at, "member-remove-batch", d, move |r| {
                r.members.retain(|x| !ms.contains(x));
                r.admins.retain(|x| !ms.contains(x));
            })
            .await;
        }

        /// A removal of `m` with `reason` and, when given, `effective_from`.
        async fn remove_with(
            &self,
            org: &UserId,
            m: &UserId,
            reason: &str,
            effective_from: Option<OffsetDateTime>,
            at: OffsetDateTime,
        ) {
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            d.insert("reason", reason);
            if let Some(t) = effective_from {
                let t = sigillr_model::format::rfc3339(t).expect("rfc3339");
                d.insert("effective_from", t.as_str());
            }
            let m = m.clone();
            self.op_on(org, at, "member-remove", d, move |r| {
                r.members.retain(|x| *x != m);
                r.admins.retain(|x| *x != m);
            })
            .await;
        }

        async fn set_status(&self, id: &UserId, status: IdentityStatus, at: OffsetDateTime) {
            let kind = match status {
                IdentityStatus::Disabled => "disable_effective",
                IdentityStatus::Retired => "retire",
                IdentityStatus::Disabling => "disable_requested",
                _ => "profile_edit",
            };
            self.reg()
                .commit(id, at, move |e| {
                    let mut r = e.identity().expect("identity").clone();
                    r.status = status;
                    e.put_identity(r)?;
                    e.push_op(OpKind::new_static(kind), By::User, None, Mapping::new())?;
                    Ok(())
                })
                .expect("status");
            self.sync().await;
        }

        async fn park(&self, id: &UserId, at: OffsetDateTime) {
            self.reg()
                .commit(id, at, move |e| {
                    let r = e.identity().expect("identity").clone();
                    let from = e.snapshot().commit;
                    e.park(ParkedRecord {
                        user_id: r.user_id,
                        kind: r.kind,
                        proofing: r.proofing,
                        parked_at: at,
                        no_valid_key_since: at - Duration::days(400),
                        parked_from: from,
                        last_op: OpSeq::FIRST,
                        keys: vec![],
                    })
                    .map(|_| ())
                })
                .expect("park");
            self.sync().await;
        }

        async fn unpark(&self, id: &UserId, at: OffsetDateTime) {
            let reader = self.reg().reader().clone();
            self.reg()
                .commit(id, at, move |e| {
                    let from = e.parked().expect("parked").parked_from;
                    let snap = reader.snapshot(from)?;
                    e.unpark(&snap)?;
                    e.push_op(OpKind::UNPARK, By::Service, None, Mapping::new())?;
                    Ok(())
                })
                .expect("unpark");
            self.sync().await;
        }
    }

    fn ids(rows: &[sigillr_index::MemberRow]) -> Vec<String> {
        rows.iter().map(|m| m.user_id.as_str().to_owned()).collect()
    }

    fn former(p: &sigillr_index::FormerMembersPage) -> Vec<(String, EndedHow)> {
        p.former
            .iter()
            .map(|f| (f.user_id.as_str().to_owned(), f.how))
            .collect()
    }

    /// An organisation with alice, bob, carol, dave and erin, all listed in 2026-01.
    async fn five() -> (World, UserId, Vec<UserId>) {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let mut ms = Vec::new();
        for (n, m) in ["alice", "bob", "carol", "dave", "erin"].iter().enumerate() {
            let id = w.person(m, &format!("Person {m}")).await;
            w.add(&org, &id, day(2026, 1, 1 + n as u8)).await;
            ms.push(id);
        }
        (w, org, ms)
    }

    /// FTR-034 R-2.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn members_of_omits_ended_members() {
        let (w, org, ms) = five().await;
        w.set_status(&ms[1], IdentityStatus::Disabled, day(2026, 2, 1))
            .await;
        w.set_status(&ms[2], IdentityStatus::Retired, day(2026, 2, 2))
            .await;
        w.park(&ms[3], day(2026, 2, 3)).await;
        w.set_status(&ms[4], IdentityStatus::Disabling, day(2026, 2, 4))
            .await;
        let page = w.ix.members_of(&org, None, 50).await.expect("members");
        assert_eq!(ids(&page.members), vec!["alice", "erin"]);
        for m in &ms[1..4] {
            assert!(w.ix.memberships_of(m).await.expect("of").0.is_empty());
        }
    }

    /// FTR-034 R-2.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn memberships_of_omits_an_ended_member() {
        let (w, org, ms) = five().await;
        assert_eq!(w.ix.memberships_of(&ms[0]).await.expect("of").0.len(), 1);
        w.set_status(&ms[0], IdentityStatus::Disabled, day(2026, 2, 1))
            .await;
        assert!(w.ix.memberships_of(&ms[0]).await.expect("of").0.is_empty());
        // The organisation's record still names her.
        let (rec, _) = w.ix.identity(&org).await.expect("org");
        assert!(rec.expect("org").identity.record.members.contains(&ms[0]));
    }

    /// FTR-034 R-2.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn members_page_cursor_skips_ended_members() {
        let (w, org, ms) = five().await;
        w.set_status(&ms[0], IdentityStatus::Disabled, day(2026, 2, 1))
            .await;
        w.set_status(&ms[2], IdentityStatus::Retired, day(2026, 2, 1))
            .await;
        let p1 = w.ix.members_of(&org, None, 2).await.expect("p1");
        assert_eq!(ids(&p1.members), vec!["bob", "dave"]);
        assert_eq!(p1.next.as_ref(), Some(&ms[3]));
        let p2 =
            w.ix.members_of(&org, p1.next.as_ref(), 2)
                .await
                .expect("p2");
        assert_eq!(ids(&p2.members), vec!["erin"]);
        assert_eq!(p2.next, None);
    }

    /// FTR-034 R-2.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn unparked_member_is_listed_again() {
        let (w, org, ms) = five().await;
        w.park(&ms[1], day(2026, 2, 1)).await;
        assert!(
            !ids(&w.ix.members_of(&org, None, 50).await.expect("m").members)
                .contains(&"bob".to_owned())
        );
        let f = w.ix.former_members(&org, None, 50).await.expect("former");
        assert_eq!(former(&f), vec![("bob".to_owned(), EndedHow::Ended)]);
        w.unpark(&ms[1], day(2026, 3, 1)).await;
        assert!(
            ids(&w.ix.members_of(&org, None, 50).await.expect("m").members)
                .contains(&"bob".to_owned())
        );
        assert_eq!(w.ix.memberships_of(&ms[1]).await.expect("of").0.len(), 1);
        assert!(
            w.ix.former_members(&org, None, 50)
                .await
                .expect("f")
                .former
                .is_empty()
        );
    }

    /// FTR-034 R-4.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn ended_memberships_of_lists_parked_retired_and_disabled_orgs() {
        let mut w = World::new().await;
        let alice = w.person("alice", "Alice").await;
        let mut orgs = Vec::new();
        for o in ["org-a", "org-b", "org-c", "org-d"] {
            let id = w.org(o).await;
            w.add(&id, &alice, day(2026, 1, 1)).await;
            orgs.push(id);
        }
        assert!(
            w.ix.ended_memberships_of(&alice)
                .await
                .expect("none")
                .0
                .is_empty()
        );
        w.set_status(&orgs[0], IdentityStatus::Disabled, day(2026, 3, 1))
            .await;
        w.set_status(&orgs[1], IdentityStatus::Retired, day(2026, 3, 2))
            .await;
        w.park(&orgs[2], day(2026, 3, 3)).await;
        let (ended, commit) = w.ix.ended_memberships_of(&alice).await.expect("ended");
        assert_eq!(commit, w.reg().head());
        assert_eq!(
            ended,
            vec![
                EndedOrg {
                    org_user_id: orgs[2].clone(),
                    org_name: "org-c".into(),
                    state: OrgEnd::Parked,
                    ended_at: day(2026, 3, 3),
                    reason: None,
                    vouched_until: None,
                },
                EndedOrg {
                    org_user_id: orgs[1].clone(),
                    org_name: "Org org-b".into(),
                    state: OrgEnd::Retired,
                    ended_at: day(2026, 3, 2),
                    reason: None,
                    vouched_until: None,
                },
                EndedOrg {
                    org_user_id: orgs[0].clone(),
                    org_name: "Org org-a".into(),
                    state: OrgEnd::Disabled,
                    ended_at: day(2026, 3, 1),
                    reason: None,
                    vouched_until: None,
                },
            ]
        );
    }

    /// FTR-034 R-4.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn parked_org_members_are_kept_for_the_notice() {
        let mut w = World::new().await;
        let alice = w.person("alice", "Alice").await;
        let bob = w.person("bob", "Bob").await;
        let org = w.org("acme").await;
        w.add(&org, &alice, day(2026, 1, 1)).await;
        w.add(&org, &bob, day(2026, 1, 2)).await;
        w.park(&org, day(2026, 4, 1)).await;
        for m in [&alice, &bob] {
            let (e, _) = w.ix.ended_memberships_of(m).await.expect("ended");
            assert_eq!(e.len(), 1);
            assert_eq!(e[0].state, OrgEnd::Parked);
            assert_eq!(e[0].ended_at, day(2026, 4, 1));
        }
        let before = w.ix.ended_memberships_of(&alice).await.expect("before");
        w.ix.rebuild(w.reg().reader(), w.reg().head())
            .await
            .expect("rebuild");
        assert_eq!(
            w.ix.ended_memberships_of(&alice).await.expect("after"),
            before
        );
    }

    /// FTR-034 R-5.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn former_members_include_ended_members_with_their_end_date() {
        let (w, org, ms) = five().await;
        w.end(&org, &ms[0], "member-leave", day(2026, 2, 1)).await;
        w.end(&org, &ms[1], "member-remove", day(2026, 2, 2)).await;
        w.set_status(&ms[2], IdentityStatus::Disabled, day(2026, 2, 3))
            .await;
        w.park(&ms[3], day(2026, 2, 4)).await;
        let page = w.ix.former_members(&org, None, 50).await.expect("former");
        assert_eq!(page.commit, w.reg().head());
        assert_eq!(
            former(&page),
            vec![
                ("dave".to_owned(), EndedHow::Ended),
                ("carol".to_owned(), EndedHow::Ended),
                ("bob".to_owned(), EndedHow::Removed),
                ("alice".to_owned(), EndedHow::Left),
            ]
        );
        let dates: Vec<_> = page.former.iter().map(|f| (f.from, f.to)).collect();
        assert_eq!(
            dates,
            vec![
                (day(2026, 1, 4), day(2026, 2, 4)),
                (day(2026, 1, 3), day(2026, 2, 3)),
                (day(2026, 1, 2), day(2026, 2, 2)),
                (day(2026, 1, 1), day(2026, 2, 1)),
            ]
        );
        // A person and an unknown id have no former members.
        assert!(
            w.ix.former_members(&ms[4], None, 50)
                .await
                .expect("p")
                .former
                .is_empty()
        );
    }

    /// FTR-034 R-5.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn former_members_order_and_cursor() {
        let (w, org, ms) = five().await;
        // Same end time for three (a batch), then two later ones.
        w.batch(&org, &[&ms[0], &ms[1], &ms[2]], day(2026, 2, 1))
            .await;
        w.end(&org, &ms[3], "member-leave", day(2026, 3, 1)).await;
        w.end(&org, &ms[4], "member-remove", day(2026, 3, 1)).await;
        let all = w.ix.former_members(&org, None, 50).await.expect("all");
        let order = former(&all);
        assert_eq!(
            order.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
            vec!["dave", "erin", "alice", "bob", "carol"]
        );
        let mut seen = Vec::new();
        let mut after: Option<FormerCursor> = None;
        loop {
            let p =
                w.ix.former_members(&org, after.as_ref(), 2)
                    .await
                    .expect("page");
            seen.extend(former(&p));
            match p.next {
                Some(n) => after = Some(FormerCursor::parse(&n).expect("cursor")),
                None => break,
            }
        }
        assert_eq!(seen, order);
    }

    /// FTR-034 R-5.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn history_projection_rebuilds_identically() {
        let (w, org, ms) = five().await;
        w.role(&org, &ms[0], true, day(2026, 1, 10)).await;
        w.end(&org, &ms[0], "member-leave", day(2026, 2, 1)).await;
        w.end(&org, &ms[1], "member-remove", day(2026, 2, 2)).await;
        w.add(&org, &ms[1], day(2026, 2, 5)).await;
        w.batch(&org, &[&ms[1], &ms[2]], day(2026, 3, 1)).await;
        w.set_status(&ms[3], IdentityStatus::Retired, day(2026, 3, 2))
            .await;
        let f = Filters::default();
        let before = (
            w.ix.former_members(&org, None, 100).await.expect("f"),
            w.ix.former_years(&org, &f).await.expect("y"),
            w.ix.person_timeline(&ms[1]).await.expect("t"),
        );
        assert_eq!(before.0.former.len(), 5);
        w.ix.rebuild(w.reg().reader(), w.reg().head())
            .await
            .expect("rebuild");
        let after = (
            w.ix.former_members(&org, None, 100).await.expect("f"),
            w.ix.former_years(&org, &f).await.expect("y"),
            w.ix.person_timeline(&ms[1]).await.expect("t"),
        );
        assert_eq!(before, after);
    }

    /// FTR-036 R-3: a member whose identity ended reads reason `ended`, vouched for until the end;
    /// an admin's removal with reason `ended` keeps `how` removed and reads reason `ended`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn ended_member_span_reads_reason_ended() {
        let (w, org, ms) = five().await;
        w.set_status(&ms[3], IdentityStatus::Retired, day(2026, 3, 2))
            .await;
        w.remove_with(&org, &ms[0], "ended", None, day(2026, 3, 5))
            .await;
        let p = w.ix.former_members(&org, None, 50).await.expect("former");
        let got: Vec<_> = p
            .former
            .iter()
            .map(|f| {
                (
                    f.user_id.as_str().to_owned(),
                    f.how,
                    f.reason,
                    f.vouched_until == f.to,
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "alice".into(),
                    EndedHow::Removed,
                    RemovalReason::Ended,
                    true
                ),
                ("dave".into(), EndedHow::Ended, RemovalReason::Ended, true),
            ]
        );
        let spans =
            w.ix.membership_spans(&org, &ms[3])
                .await
                .expect("spans")
                .expect("an organisation");
        assert_eq!(spans.current, None);
        assert_eq!(spans.ended.len(), 1);
        assert_eq!(spans.ended[0].reason, RemovalReason::Ended);
        assert_eq!(spans.ended[0].to, day(2026, 3, 2));
        assert_eq!(spans.ended[0].vouched_until, day(2026, 3, 2));
        assert_eq!(spans.org_status, IdentityStatus::Active);
        assert_eq!(spans.commit, w.reg().head());
        // A current member answers its current span only; a stranger answers nothing; a person
        // is not an organisation.
        let bob =
            w.ix.membership_spans(&org, &ms[1])
                .await
                .expect("spans")
                .expect("an organisation");
        assert_eq!(bob.current.map(|c| c.since), Some(day(2026, 1, 2)));
        assert!(bob.ended.is_empty() && !bob.truncated);
        let nobody = UserId::from_registry("nobody").expect("user_id");
        let none =
            w.ix.membership_spans(&org, &nobody)
                .await
                .expect("spans")
                .expect("an organisation");
        assert!(none.current.is_none() && none.ended.is_empty());
        assert_eq!(
            w.ix.membership_spans(&ms[1], &ms[2]).await.expect("person"),
            None
        );
        assert_eq!(
            w.ix.membership_spans(&nobody, &ms[2])
                .await
                .expect("unknown"),
            None
        );
    }

    /// FTR-036 R-3: the reasons, vouched-until times, the notice rows and the forge-key column
    /// rebuild identically from the registry.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn membership_time_projection_rebuilds_identically() {
        let (w, org, ms) = five().await;
        let cause = day(2026, 1, 20);
        w.remove_with(&org, &ms[0], "for_cause", Some(cause), day(2026, 2, 1))
            .await;
        w.end(&org, &ms[1], "member-leave", day(2026, 2, 2)).await;
        w.add(&org, &ms[0], day(2026, 2, 5)).await;
        w.remove_with(&org, &ms[0], "left", None, day(2026, 2, 9))
            .await;
        let mut d = Mapping::new();
        d.insert(
            "members",
            Value::Seq(vec![
                Value::from(ms[2].as_str()),
                Value::from(ms[4].as_str()),
            ]),
        );
        d.insert("count", 2_u64);
        d.insert("reason", "for_cause");
        d.insert("effective_from", "2026-02-10T00:00:00Z");
        let gone = [ms[2].clone(), ms[4].clone()];
        w.op_on(&org, day(2026, 2, 11), "member-remove-batch", d, move |r| {
            r.members.retain(|x| !gone.contains(x));
        })
        .await;
        w.set_status(&ms[3], IdentityStatus::Retired, day(2026, 3, 2))
            .await;
        // A forge key, designated by op.
        let blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20forge-key-rebuild-blob-32-bytes";
        let fp = sigillr_model::Fingerprint::of_ssh_blob(blob);
        let t = day(2026, 3, 3);
        w.reg()
            .commit(&org, t, move |e| {
                let seq = e.push_op(OpKind::BIND, By::User, Some(fp), Mapping::new())?;
                e.put_key(sigillr_model::KeyRecord {
                    fingerprint: fp,
                    key_type: sigillr_model::KeyType::Ssh,
                    usage: sigillr_model::KeyUsage::Signing,
                    algorithm: "ssh-ed25519".into(),
                    public_key: "ssh-ed25519 AAAA".into(),
                    not_before: t,
                    not_after: None,
                    issuer: sigillr_model::Issuer::SelfSigned,
                    status: sigillr_model::KeyStatus::Active,
                    bound: sigillr_model::Bound { at: t, op: seq },
                    binding_until: None,
                    revoked: None,
                    subkeys: Vec::new(),
                })?;
                let mut d = Mapping::new();
                d.insert("forge_key", fp.to_string());
                d.insert("forge", true);
                e.push_op(OpKind::new_static("forge-key-set"), By::User, None, d)?;
                Ok(())
            })
            .expect("forge key");
        w.sync().await;
        let read = || async {
            let mut spans = Vec::new();
            for m in &ms {
                spans.push(w.ix.membership_spans(&org, m).await.expect("spans"));
            }
            (
                w.ix.former_members(&org, None, 100).await.expect("f"),
                spans,
                w.ix.removed_memberships_of(&ms[0], day(2026, 1, 1))
                    .await
                    .expect("notice"),
                w.ix.key(&fp)
                    .await
                    .expect("key")
                    .0
                    .expect("bound")
                    .forge_attestation,
            )
        };
        let before = read().await;
        assert!(before.3, "the forge key is designated");
        let alice = before.1[0].as_ref().expect("alice");
        let got: Vec<_> = alice
            .ended
            .iter()
            .map(|f| (f.reason, f.vouched_until))
            .collect();
        assert_eq!(
            got,
            vec![
                (RemovalReason::Left, day(2026, 2, 9)),
                (RemovalReason::ForCause, cause),
            ]
        );
        let carol = before.1[2].as_ref().expect("carol");
        assert_eq!(
            carol.ended[0].vouched_until,
            sigillr_model::format::parse_rfc3339("2026-02-10T00:00:00Z").expect("time")
        );
        w.ix.rebuild(w.reg().reader(), w.reg().head())
            .await
            .expect("rebuild");
        assert_eq!(before, read().await);
    }

    /// FTR-034 R-11.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn batch_history_gives_one_removed_span_per_member() {
        let (w, org, ms) = five().await;
        w.batch(&org, &[&ms[0], &ms[2], &ms[4]], day(2026, 2, 1))
            .await;
        let p = w.ix.former_members(&org, None, 50).await.expect("former");
        let got: Vec<_> = p
            .former
            .iter()
            .map(|f| (f.user_id.as_str().to_owned(), f.from, f.to, f.how))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "alice".into(),
                    day(2026, 1, 1),
                    day(2026, 2, 1),
                    EndedHow::Removed
                ),
                (
                    "carol".into(),
                    day(2026, 1, 3),
                    day(2026, 2, 1),
                    EndedHow::Removed
                ),
                (
                    "erin".into(),
                    day(2026, 1, 5),
                    day(2026, 2, 1),
                    EndedHow::Removed
                ),
            ]
        );
        w.ix.rebuild(w.reg().reader(), w.reg().head())
            .await
            .expect("rebuild");
        assert_eq!(w.ix.former_members(&org, None, 50).await.expect("again"), p);
    }

    fn hits(p: &sigillr_index::MemberSearchPage) -> Vec<(String, bool)> {
        p.hits
            .iter()
            .map(|h| {
                (
                    h.user_id.as_str().to_owned(),
                    matches!(h.state, HitState::Former { .. }),
                )
            })
            .collect()
    }

    /// An organisation with current members sam, samira, jose (pseudonym "José Núñez") and
    /// former members samuel (left) and sammy (identity disabled).
    async fn searchable() -> (World, UserId) {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let sam = w.person("sam", "Sam Smith").await;
        let samira = w.person("samira", "Samira Q").await;
        let jose = w.person("jose", "José Núñez").await;
        let samuel = w.person("samuel", "Samuel Old").await;
        let sammy = w.person("sammy", "Sammy Gone").await;
        for m in [&sam, &samira, &jose, &samuel, &sammy] {
            w.add(&org, m, day(2026, 1, 1)).await;
        }
        w.end(&org, &samuel, "member-leave", day(2026, 2, 1)).await;
        w.set_status(&sammy, IdentityStatus::Disabled, day(2026, 2, 2))
            .await;
        (w, org)
    }

    /// FTR-034 R-7.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn member_search_matches_user_id_prefix_and_pseudonym_word() {
        let (w, org) = searchable().await;
        let p =
            w.ix.search_members(&org, "jos", Scope::Both, None, 50, None)
                .await
                .expect("by id");
        assert_eq!(hits(&p), vec![("jose".into(), false)]);
        let p =
            w.ix.search_members(&org, "Nunez", Scope::Both, None, 50, None)
                .await
                .expect("by pseudonym");
        assert_eq!(hits(&p), vec![("jose".into(), false)]);
        let p =
            w.ix.search_members(&org, "smith", Scope::Both, None, 50, None)
                .await
                .expect("by pseudonym");
        assert_eq!(hits(&p), vec![("sam".into(), false)]);
        // Sammy's identity ended: found by user_id only, never by pseudonym.
        let p =
            w.ix.search_members(&org, "gone", Scope::Both, None, 50, None)
                .await
                .expect("ended pseudonym");
        assert!(p.hits.is_empty());
        assert_eq!(p.commit, w.reg().head());
    }

    /// FTR-034 R-7.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn member_search_scope_current_former_both() {
        let (w, org) = searchable().await;
        let get = |scope| {
            let ix = &w.ix;
            let org = org.clone();
            async move {
                hits(
                    &ix.search_members(&org, "sam", scope, None, 50, None)
                        .await
                        .expect("search"),
                )
            }
        };
        assert_eq!(
            get(Scope::Current).await,
            vec![("sam".into(), false), ("samira".into(), false)]
        );
        assert_eq!(
            get(Scope::Former).await,
            vec![("sammy".into(), true), ("samuel".into(), true)]
        );
        assert_eq!(
            get(Scope::Both).await,
            vec![
                ("sam".into(), false),
                ("samira".into(), false),
                ("sammy".into(), true),
                ("samuel".into(), true),
            ]
        );
    }

    /// FTR-034 R-7.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn member_search_respects_the_listing_cutoff() {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        w.register("newbie", Kind::Person, "Fresh Face", day(2026, 6, 1))
            .await;
        let newbie = uid("newbie");
        w.add(&org, &newbie, day(2026, 6, 2)).await;
        let cutoff = Some(day(2026, 5, 1));
        let p =
            w.ix.search_members(&org, "fresh", Scope::Both, None, 50, cutoff)
                .await
                .expect("pseudonym under probation");
        assert!(p.hits.is_empty());
        let p =
            w.ix.search_members(&org, "newb", Scope::Both, None, 50, cutoff)
                .await
                .expect("by user_id");
        assert_eq!(hits(&p), vec![("newbie".into(), false)]);
        let p =
            w.ix.search_members(&org, "fresh", Scope::Both, None, 50, Some(day(2026, 7, 1)))
                .await
                .expect("past probation");
        assert_eq!(hits(&p), vec![("newbie".into(), false)]);
    }

    /// FTR-034 R-7.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn member_search_cursor_pages_by_user_id() {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let mut all = Vec::new();
        for n in 0..55 {
            let id = w
                .person(&format!("mem{n:02}"), &format!("Member {n}"))
                .await;
            w.add(&org, &id, day(2026, 1, 1)).await;
            all.push(id.as_str().to_owned());
        }
        // mem00 left and came back: one current hit and one former hit.
        w.end(&org, &uid("mem00"), "member-leave", day(2026, 2, 1))
            .await;
        w.add(&org, &uid("mem00"), day(2026, 2, 2)).await;
        let p1 =
            w.ix.search_members(&org, "mem", Scope::Both, None, 50, None)
                .await
                .expect("p1");
        assert_eq!(p1.hits.len(), 50);
        assert_eq!(hits(&p1)[0], ("mem00".into(), false));
        assert_eq!(hits(&p1)[1], ("mem00".into(), true));
        let after = MemberCursor::parse(p1.next.as_deref().expect("next")).expect("cursor");
        let p2 =
            w.ix.search_members(&org, "mem", Scope::Both, Some(&after), 50, None)
                .await
                .expect("p2");
        assert_eq!(p2.hits.len(), 6);
        assert_eq!(p2.next, None);
        let mut got: Vec<String> = p1
            .hits
            .iter()
            .chain(p2.hits.iter())
            .filter(|h| matches!(h.state, HitState::Current { .. }))
            .map(|h| h.user_id.as_str().to_owned())
            .collect();
        got.dedup();
        assert_eq!(got, all);
    }

    /// FTR-034 R-7.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn member_search_too_short_is_refused() {
        let (w, org) = searchable().await;
        let e =
            w.ix.search_members(&org, " s ", Scope::Both, None, 50, None)
                .await
                .expect_err("too short");
        assert!(matches!(e, IndexError::QueryTooShort), "{e:?}");
        let e =
            w.ix.search_members(&org, &"s".repeat(33), Scope::Both, None, 50, None)
                .await
                .expect_err("too long");
        assert!(matches!(e, IndexError::QueryTooLong), "{e:?}");
    }

    /// Spans ending over 2024 to 2026 for the drill-down: 2024: 2 left; 2025: 3 removed (one an
    /// admin); 2026-03: 120 removed by batch; 2026-04: carol ended.
    async fn drilldown() -> (World, UserId) {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let a = w.person("aaa", "A").await;
        let b = w.person("bbb", "B").await;
        w.add(&org, &a, day(2024, 1, 1)).await;
        w.add(&org, &b, day(2024, 1, 2)).await;
        w.end(&org, &a, "member-leave", day(2024, 5, 1)).await;
        w.end(&org, &b, "member-leave", day(2024, 6, 1)).await;
        for (n, m) in ["ccc", "ddd", "eee"].iter().enumerate() {
            let id = w.person(m, m).await;
            w.add(&org, &id, day(2025, 1, 1)).await;
            if n == 0 {
                w.role(&org, &id, true, day(2025, 1, 2)).await;
            }
            w.end(&org, &id, "member-remove", day(2025, 7, 1 + n as u8))
                .await;
        }
        let mut big = Vec::new();
        for n in 0..120 {
            let id = w.person(&format!("b{n:03}"), &format!("Big {n}")).await;
            w.add(&org, &id, day(2026, 1, 1)).await;
            big.push(id);
        }
        let refs: Vec<&UserId> = big.iter().collect();
        w.batch(&org, &refs, day(2026, 3, 10)).await;
        let carol = w.person("carol", "Carol").await;
        w.add(&org, &carol, day(2026, 1, 1)).await;
        w.set_status(&carol, IdentityStatus::Disabled, day(2026, 4, 2))
            .await;
        (w, org)
    }

    /// FTR-034 R-8.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn former_years_count_spans_by_year_with_filters() {
        let (w, org) = drilldown().await;
        let y = |f: Filters| {
            let ix = &w.ix;
            let org = org.clone();
            async move {
                ix.former_years(&org, &f)
                    .await
                    .expect("years")
                    .0
                    .iter()
                    .map(|y| (y.year, y.count))
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(
            y(Filters::default()).await,
            vec![(2026, 121), (2025, 3), (2024, 2)]
        );
        assert_eq!(
            y(Filters {
                how: Some(EndedHow::Left),
                was_admin: false
            })
            .await,
            vec![(2024, 2)]
        );
        assert_eq!(
            y(Filters {
                how: Some(EndedHow::Ended),
                was_admin: false
            })
            .await,
            vec![(2026, 1)]
        );
        assert_eq!(
            y(Filters {
                how: None,
                was_admin: true
            })
            .await,
            vec![(2025, 1)]
        );
    }

    /// FTR-034 R-8.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn former_months_count_spans_by_month() {
        let (w, org) = drilldown().await;
        let (months, commit) =
            w.ix.former_months(&org, 2026, &Filters::default())
                .await
                .expect("months");
        assert_eq!(commit, w.reg().head());
        assert_eq!(months.len(), 12);
        let counts: Vec<u32> = months.iter().map(|m| m.count).collect();
        assert_eq!(counts, vec![0, 0, 120, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(months[0].month, 1);
        let (removed, _) =
            w.ix.former_months(
                &org,
                2026,
                &Filters {
                    how: Some(EndedHow::Removed),
                    was_admin: false,
                },
            )
            .await
            .expect("months");
        assert_eq!(removed[3].count, 0);
        let (y25, _) =
            w.ix.former_months(&org, 2025, &Filters::default())
                .await
                .expect("months");
        assert_eq!(y25[6].count, 3);
    }

    /// FTR-034 R-8.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn former_month_page_orders_and_pages_by_50() {
        let (w, org) = drilldown().await;
        let f = Filters::default();
        let mut sizes = Vec::new();
        let mut seen = Vec::new();
        let mut after: Option<FormerCursor> = None;
        loop {
            let p =
                w.ix.former_month_page(&org, 2026, 3, &f, after.as_ref(), 50)
                    .await
                    .expect("page");
            sizes.push(p.former.len());
            seen.extend(p.former.iter().map(|x| x.user_id.as_str().to_owned()));
            match p.next {
                Some(n) => after = Some(FormerCursor::parse(&n).expect("cursor")),
                None => break,
            }
        }
        assert_eq!(sizes, vec![50, 50, 20]);
        let mut sorted = seen.clone();
        sorted.sort();
        assert_eq!(seen, sorted);
        // At most 50 a page even when more is asked.
        let p =
            w.ix.former_month_page(&org, 2026, 3, &f, None, 500)
                .await
                .expect("clamped");
        assert_eq!(p.former.len(), 50);
    }

    /// Three admins (a1..a3) and three members (m1..m3), joined over 2026.
    async fn roles() -> (World, UserId) {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let dates = [
            day(2026, 1, 1),
            day(2026, 6, 1),
            day(2026, 11, 10),
            day(2025, 1, 1),
            day(2026, 11, 15),
            day(2026, 3, 1),
        ];
        for (n, m) in ["ad1", "ad2", "ad3", "me1", "me2", "me3"]
            .iter()
            .enumerate()
        {
            let id = w.person(m, m).await;
            w.add(&org, &id, dates[n]).await;
            if m.starts_with('a') {
                w.role(&org, &id, true, dates[n]).await;
            }
        }
        (w, org)
    }

    /// FTR-034 R-9.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn current_members_list_admins_first_with_since() {
        let (w, org) = roles().await;
        let p =
            w.ix.members_by_role(&org, None, None, 100)
                .await
                .expect("page");
        assert_eq!(
            ids(&p.members),
            vec!["ad1", "ad2", "ad3", "me1", "me2", "me3"]
        );
        assert!(p.members[..3].iter().all(|m| m.admin));
        assert!(p.members[3..].iter().all(|m| !m.admin));
        assert_eq!(p.members[3].since, day(2025, 1, 1));
        assert_eq!(p.commit, w.reg().head());
    }

    /// FTR-034 R-9.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn current_members_joined_filter_30_days_and_year() {
        let (w, org) = roles().await;
        let now = day(2026, 12, 1);
        let p =
            w.ix.members_by_role(&org, Some(now - Duration::days(30)), None, 100)
                .await
                .expect("30 days");
        assert_eq!(ids(&p.members), vec!["ad3", "me2"]);
        let p =
            w.ix.members_by_role(&org, Some(now - Duration::days(365)), None, 100)
                .await
                .expect("a year");
        assert_eq!(ids(&p.members), vec!["ad1", "ad2", "ad3", "me2", "me3"]);
    }

    /// FTR-034 R-9.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn current_members_cursor_crosses_the_admin_boundary() {
        let (w, org) = roles().await;
        let mut seen = Vec::new();
        let mut after: Option<RoleCursor> = None;
        loop {
            let p =
                w.ix.members_by_role(&org, None, after.as_ref(), 2)
                    .await
                    .expect("page");
            seen.extend(ids(&p.members));
            if p.next.is_none() {
                break;
            }
            let last = p.members.last().expect("last");
            let text = RoleCursor::after(last).to_string();
            after = Some(RoleCursor::parse(&text).expect("cursor"));
        }
        assert_eq!(seen, vec!["ad1", "ad2", "ad3", "me1", "me2", "me3"]);
    }

    /// FTR-034 R-10.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn org_timeline_counts_joins_and_endings_per_month() {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let a = w.person("aaa", "A").await;
        let b = w.person("bbb", "B").await;
        let c = w.person("ccc", "C").await;
        w.add(&org, &a, day(2026, 1, 5)).await;
        w.add(&org, &b, day(2026, 1, 6)).await;
        w.add(&org, &c, day(2026, 2, 1)).await;
        w.end(&org, &a, "member-leave", day(2026, 2, 3)).await;
        w.add(&org, &a, day(2026, 3, 1)).await;
        w.set_status(&b, IdentityStatus::Disabled, day(2026, 3, 9))
            .await;
        let (series, commit) = w.ix.org_timeline(&org, day(2026, 11, 20)).await.expect("t");
        assert_eq!(commit, w.reg().head());
        let at = |y: i32, m: u8| {
            let first = time::Date::from_calendar_date(y, time::Month::try_from(m).expect("m"), 1)
                .expect("date");
            let s = series.iter().find(|s| s.month == first).expect("month");
            (s.joins, s.endings)
        };
        assert_eq!(at(2026, 1), (2, 0));
        assert_eq!(at(2026, 2), (1, 1));
        assert_eq!(at(2026, 3), (1, 1));
        assert_eq!(at(2026, 4), (0, 0));
    }

    /// FTR-034 R-10.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn org_timeline_covers_24_months_with_empty_months() {
        let mut w = World::new().await;
        let org = w.org("acme").await;
        let (series, _) = w.ix.org_timeline(&org, day(2026, 11, 20)).await.expect("t");
        assert_eq!(series.len(), 24);
        assert!(series.iter().all(|s| s.joins == 0 && s.endings == 0));
        let first = |y: i32, m: u8| {
            time::Date::from_calendar_date(y, time::Month::try_from(m).expect("m"), 1)
                .expect("date")
        };
        assert_eq!(series[0].month, first(2024, 12));
        assert_eq!(series[23].month, first(2026, 11));
        // A join older than the window is not counted.
        let a = w.person("aaa", "A").await;
        w.add(&org, &a, day(2024, 11, 30)).await;
        let (series, _) = w.ix.org_timeline(&org, day(2026, 11, 20)).await.expect("t");
        assert!(series.iter().all(|s| s.joins == 0));
    }

    /// FTR-034 R-10.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn person_timeline_lists_spans_and_open_memberships() {
        let mut w = World::new().await;
        let multi = w.person("multi", "Multi").await;
        let o1 = w.org("org-a").await;
        let o2 = w.org("org-b").await;
        let o3 = w.org("org-c").await;
        let o4 = w.org("org-d").await;
        w.add(&o1, &multi, day(2025, 1, 1)).await;
        w.end(&o1, &multi, "member-leave", day(2025, 6, 1)).await;
        w.add(&o2, &multi, day(2025, 2, 1)).await;
        w.end(&o2, &multi, "member-remove", day(2025, 8, 1)).await;
        w.add(&o3, &multi, day(2025, 3, 1)).await;
        w.add(&o4, &multi, day(2025, 4, 1)).await;
        w.set_status(&o4, IdentityStatus::Retired, day(2025, 9, 1))
            .await;
        let (spans, _) = w.ix.person_timeline(&multi).await.expect("timeline");
        let got: Vec<_> = spans
            .iter()
            .map(|s| (s.org_user_id.as_str().to_owned(), s.from, s.to, s.how))
            .collect();
        assert_eq!(
            got,
            vec![
                ("org-c".into(), day(2025, 3, 1), None, None),
                (
                    "org-b".into(),
                    day(2025, 2, 1),
                    Some(day(2025, 8, 1)),
                    Some(EndedHow::Removed)
                ),
                (
                    "org-a".into(),
                    day(2025, 1, 1),
                    Some(day(2025, 6, 1)),
                    Some(EndedHow::Left)
                ),
            ]
        );
        assert_eq!(spans[0].org_name, "Org org-c");
    }

    /// FTR-034 R-12.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn removed_memberships_of_lists_removals_in_the_window() {
        let mut w = World::new().await;
        let alice = w.person("alice", "Alice").await;
        let o1 = w.org("org-a").await;
        let o2 = w.org("org-b").await;
        let o3 = w.org("org-c").await;
        for o in [&o1, &o2, &o3] {
            w.add(o, &alice, day(2026, 1, 1)).await;
        }
        let now = day(2026, 11, 20);
        w.end(&o1, &alice, "member-remove", now - Duration::days(10))
            .await;
        w.end(&o2, &alice, "member-remove", now - Duration::days(40))
            .await;
        // Leaving gives no notice.
        w.end(&o3, &alice, "member-leave", now - Duration::days(5))
            .await;
        let (got, commit) =
            w.ix.removed_memberships_of(&alice, now - Duration::days(30))
                .await
                .expect("removed");
        assert_eq!(commit, w.reg().head());
        assert_eq!(
            got,
            vec![EndedOrg {
                org_user_id: o1,
                org_name: "Org org-a".into(),
                state: OrgEnd::Removed,
                ended_at: now - Duration::days(10),
                reason: Some(RemovalReason::Removed),
                vouched_until: Some(now - Duration::days(10)),
            }]
        );
    }

    /// FTR-034 R-12.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn removal_notice_skips_members_who_were_re_added() {
        let mut w = World::new().await;
        let alice = w.person("alice", "Alice").await;
        let org = w.org("acme").await;
        let now = day(2026, 11, 20);
        w.add(&org, &alice, day(2026, 1, 1)).await;
        w.end(&org, &alice, "member-remove", now - Duration::days(10))
            .await;
        let since = now - Duration::days(30);
        assert_eq!(
            w.ix.removed_memberships_of(&alice, since)
                .await
                .expect("r")
                .0
                .len(),
            1
        );
        w.add(&org, &alice, now - Duration::days(2)).await;
        assert!(
            w.ix.removed_memberships_of(&alice, since)
                .await
                .expect("r")
                .0
                .is_empty()
        );
    }

    /// FTR-034 R-12.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn removal_notice_per_member_of_a_batch() {
        let (w, org, ms) = five().await;
        let at = day(2026, 11, 10);
        w.batch(&org, &[&ms[0], &ms[1], &ms[2]], at).await;
        for m in &ms[..3] {
            let (got, _) =
                w.ix.removed_memberships_of(m, at - Duration::days(30))
                    .await
                    .expect("removed");
            assert_eq!(got.len(), 1, "{m}");
            assert_eq!(got[0].ended_at, at);
            assert_eq!(got[0].state, OrgEnd::Removed);
        }
        assert!(
            w.ix.removed_memberships_of(&ms[3], at - Duration::days(30))
                .await
                .expect("none")
                .0
                .is_empty()
        );
    }
}

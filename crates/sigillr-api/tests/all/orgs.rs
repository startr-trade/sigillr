//! The public organisation reads against PostgreSQL (FEAT-046 T4, R-2): the two rpcs answer as
//! the REST routes do, with the same codes. Run with `make test-pg`.

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use secrecy::SecretString;
use serde_json::Value;
use sigillr_api::grpc::pb;
use sigillr_api::grpc::pb::lookup_client::LookupClient;
use sigillr_api::{ApiState, router};
use sigillr_index::{Index, IndexConfig};
use sigillr_model::{By, Kind, Mapping, OpKind, Pseudonym, UserId};
use sigillr_store::Register;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use tower::ServiceExt;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

fn uid(s: &str) -> UserId {
    UserId::from_registry(s).expect("a user_id")
}

async fn get(app: &Router, uri: &str) -> (StatusCode, Value) {
    let r = app
        .clone()
        .oneshot(Request::get(uri).body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = r.status();
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    (status, serde_json::from_slice(&bytes).expect("a JSON body"))
}

fn pb_time(t: &Option<prost_types::Timestamp>) -> Value {
    let t = t.as_ref().expect("a time");
    let at = OffsetDateTime::from_unix_timestamp(t.seconds).expect("a time")
        + time::Duration::nanoseconds(i64::from(t.nanos));
    Value::String(
        at.format(&time::format_description::well_known::Rfc3339)
            .expect("format"),
    )
}

fn pb_members(p: &pb::MembersPage) -> Value {
    serde_json::json!({
        "members": p.members.iter().map(|m| serde_json::json!({
            "user_id": m.user_id, "since": pb_time(&m.since), "admin": m.admin,
        })).collect::<Vec<_>>(),
        "next": p.next,
        "registry_commit": p.registry_commit,
    })
}

fn pb_memberships(m: &pb::Memberships) -> Value {
    serde_json::json!({
        "memberships": m.memberships.iter().map(|m| serde_json::json!({
            "org_user_id": m.org_user_id, "org_pseudonym": m.org_pseudonym,
            "since": pb_time(&m.since), "admin": m.admin,
        })).collect::<Vec<_>>(),
        "registry_commit": m.registry_commit,
    })
}

fn code_of(s: &tonic::Status) -> &str {
    s.metadata()
        .get("sigillr-code")
        .expect("sigillr-code")
        .to_str()
        .expect("ascii")
}

/// R-2: ListMembers and GetMemberships answer as their REST routes, errors included.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn grpc_orgs_match_rest() {
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let db = TestDb::new();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    for (id, kind) in [
        ("acme", Kind::Organisation),
        ("alice", Kind::Person),
        ("bob", Kind::Person),
    ] {
        let c = reg
            .register(
                Register {
                    user_id: uid(id),
                    kind,
                    pseudonym: Some(Pseudonym::from_registry("Name").expect("pseudonym")),
                    tags: Vec::new(),
                    key: new_key(Alg::P256, now()),
                    notice_version: None,
                    binding_until: None,
                },
                now(),
            )
            .expect("register");
        ix.apply(reg.reader(), c.commit).await.expect("apply");
    }
    let c = reg
        .commit(&uid("acme"), now(), |e| {
            let mut r = e.identity().expect("acme").clone();
            r.members = vec![uid("alice"), uid("bob")];
            r.admins = vec![uid("bob")];
            e.put_identity(r)?;
            for m in ["alice", "bob"] {
                let mut d = Mapping::new();
                d.insert("member", m);
                e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
            }
            Ok(())
        })
        .expect("members");
    ix.apply(reg.reader(), c.commit).await.expect("apply");
    let app = router(ApiState::new(
        std::sync::Arc::new(sigillr_api::IndexSource::new(
            ix.clone(),
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        std::sync::Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let mut client = LookupClient::new(app.clone());

    for (after, limit) in [(None, None), (None, Some(1)), (Some("alice"), Some(1))] {
        let mut q = Vec::new();
        if let Some(a) = after {
            q.push(format!("after={a}"));
        }
        if let Some(l) = limit {
            q.push(format!("limit={l}"));
        }
        let (st, rest) = get(&app, &format!("/v1/orgs/acme/members?{}", q.join("&"))).await;
        assert_eq!(st, StatusCode::OK, "{rest}");
        let grpc = client
            .list_members(pb::ListMembersRequest {
                org: "ACME".to_owned(),
                after: after.map(str::to_owned),
                limit,
            })
            .await
            .expect("ListMembers")
            .into_inner();
        assert_eq!(pb_members(&grpc), rest);
    }
    let (_, first) = get(&app, "/v1/orgs/acme/members?limit=1").await;
    assert_eq!(first["next"], "alice");
    assert_eq!(first["members"][0]["admin"], false);
    let (_, all) = get(&app, "/v1/orgs/acme/members").await;
    assert_eq!(all["members"][1]["admin"], true);
    assert_eq!(all["next"], Value::Null);

    for who in ["alice", "bob", "acme"] {
        let (st, rest) = get(&app, &format!("/v1/identities/{who}/memberships")).await;
        assert_eq!(st, StatusCode::OK, "{rest}");
        let grpc = client
            .get_memberships(pb::GetMembershipsRequest {
                user_id: who.to_owned(),
            })
            .await
            .expect("GetMemberships")
            .into_inner();
        assert_eq!(pb_memberships(&grpc), rest);
    }
    let (_, bob) = get(&app, "/v1/identities/bob/memberships").await;
    assert_eq!(bob["memberships"][0]["org_user_id"], "acme");
    assert_eq!(bob["memberships"][0]["admin"], true);
    // The lookups carry them too.
    let (_, id) = get(&app, "/v1/identities/bob").await;
    assert_eq!(id["memberships"], bob["memberships"]);

    // Errors: the same codes on both.
    for (uri, req, status, code) in [
        (
            "/v1/orgs/alice/members",
            ("alice", None, None),
            tonic::Code::NotFound,
            "not_an_organisation",
        ),
        (
            "/v1/orgs/acme/members?limit=0",
            ("acme", None, Some(0)),
            tonic::Code::InvalidArgument,
            "bad_limit",
        ),
        (
            "/v1/orgs/acme/members?after=a%20b",
            ("acme", Some("a b"), None),
            tonic::Code::InvalidArgument,
            "bad_cursor",
        ),
        (
            "/v1/orgs/a%20b/members",
            ("a b", None, None),
            tonic::Code::InvalidArgument,
            "invalid_user_id",
        ),
    ] {
        let (_, rest) = get(&app, uri).await;
        assert_eq!(rest["code"], code, "{uri}: {rest}");
        let err = client
            .list_members(pb::ListMembersRequest {
                org: req.0.to_owned(),
                after: req.1.map(str::to_owned),
                limit: req.2,
            })
            .await
            .expect_err(code);
        assert_eq!(err.code(), status, "{code}");
        assert_eq!(code_of(&err), code);
    }
    let (st, rest) = get(&app, "/v1/orgs/acme/members?limit=500").await;
    assert_eq!(st, StatusCode::OK, "clamped, not refused: {rest}");
}

// ---- FTR-034 ----

/// Registers `ids` (organisation `acme`, the rest persons) and lists the persons in `acme`
/// with a member-add op each; returns the registry, the index and the API over the index.
async fn acme_with(tr: &TempRegistry, db: &TestDb, members: &[&str]) -> (Index, Router) {
    let reg = tr.registry();
    let ix = Index::connect(IndexConfig::new(SecretString::from(db.url()), db.tls()))
        .await
        .expect("connect");
    ix.ensure(reg.reader(), reg.head()).await.expect("ensure");
    let mut all = vec![("acme", Kind::Organisation)];
    all.extend(members.iter().map(|m| (*m, Kind::Person)));
    for (id, kind) in all {
        reg.register(
            Register {
                user_id: uid(id),
                kind,
                pseudonym: Some(Pseudonym::from_registry("Name").expect("pseudonym")),
                tags: Vec::new(),
                key: new_key(Alg::P256, now()),
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    }
    let ms: Vec<UserId> = members.iter().map(|m| uid(m)).collect();
    reg.commit(&uid("acme"), now(), move |e| {
        let mut r = e.identity().expect("acme").clone();
        r.members = ms.clone();
        r.members.sort();
        e.put_identity(r)?;
        for m in &ms {
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
        }
        Ok(())
    })
    .expect("members");
    ix.apply(reg.reader(), reg.head()).await.expect("apply");
    let app = router(ApiState::new(
        std::sync::Arc::new(sigillr_api::IndexSource::new(
            ix.clone(),
            reg.reader().clone(),
            Duration::from_secs(2),
        )),
        reg.reader().clone(),
        std::sync::Arc::new(sigillr_api::health::AlwaysReady),
    ));
    (ix, app)
}

/// Ends `member`'s membership of `acme` with op `kind` (member-leave or member-remove).
fn end_membership(tr: &TempRegistry, member: &str, kind: &'static str, at: OffsetDateTime) {
    let m = uid(member);
    tr.registry()
        .commit(&uid("acme"), at, move |e| {
            let mut r = e.identity().expect("acme").clone();
            r.members.retain(|x| *x != m);
            e.put_identity(r)?;
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            e.push_op(OpKind::new_static(kind), By::User, None, d)?;
            Ok(())
        })
        .expect("end");
}

fn set_status(tr: &TempRegistry, id: &str, status: sigillr_model::IdentityStatus) {
    tr.registry()
        .commit(&uid(id), now(), move |e| {
            let mut r = e.identity().expect("identity").clone();
            r.status = status;
            e.put_identity(r)
        })
        .expect("status");
}

fn park(tr: &TempRegistry, id: &str) {
    tr.registry()
        .commit(&uid(id), now(), |e| {
            let r = e.identity().expect("identity").clone();
            let from = e.snapshot().commit;
            e.park(sigillr_model::ParkedRecord {
                user_id: r.user_id,
                kind: r.kind,
                proofing: r.proofing,
                parked_at: now(),
                no_valid_key_since: now(),
                parked_from: from,
                last_op: sigillr_model::OpSeq::FIRST,
                keys: vec![],
            })
            .map(|_| ())
        })
        .expect("park");
}

/// FTR-034 R-2: the index and a mirror over the same registry agree on who is listed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn mirror_and_index_agree_on_ended_members() {
    use sigillr_api::LookupSource;
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (ix, _) = acme_with(&tr, &db, &["alice", "bob", "carol"]).await;
    set_status(&tr, "bob", sigillr_model::IdentityStatus::Disabled);
    park(&tr, "carol");
    let reg = tr.registry();
    ix.apply(reg.reader(), reg.head()).await.expect("apply");
    let index =
        sigillr_api::IndexSource::new(ix.clone(), reg.reader().clone(), Duration::from_secs(2));
    let mirror = sigillr_api::SnapshotSource::for_tests(
        reg.reader().clone(),
        std::sync::Arc::new(sigillr_model::SystemClock),
        "https://upstream.example",
        now(),
    );
    for (who, listed) in [("alice", true), ("bob", false), ("carol", false)] {
        let (a, ca) = index.memberships_of(&uid(who)).await.expect("index");
        let (b, cb) = mirror.memberships_of(&uid(who)).await.expect("mirror");
        assert_eq!(a, b, "{who}");
        assert_eq!(ca, cb, "{who}");
        assert_eq!(!a.is_empty(), listed, "{who}");
    }
}

/// FTR-034 R-5.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn former_members_route_pages_and_clamps_the_limit() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (ix, app) = acme_with(&tr, &db, &["alice", "bob", "carol"]).await;
    let t = now();
    end_membership(&tr, "alice", "member-leave", t + time::Duration::seconds(1));
    end_membership(&tr, "bob", "member-remove", t + time::Duration::seconds(2));
    ix.apply(tr.registry().reader(), tr.registry().head())
        .await
        .expect("apply");
    let (st, all) = get(&app, "/v1/orgs/ACME/former-members").await;
    assert_eq!(st, StatusCode::OK, "{all}");
    assert_eq!(all["former_members"][0]["user_id"], "bob");
    assert_eq!(all["former_members"][0]["how"], "removed");
    assert_eq!(all["former_members"][1]["user_id"], "alice");
    assert_eq!(all["former_members"][1]["how"], "left");
    assert_eq!(all["next"], Value::Null);
    assert_eq!(all["registry_commit"], tr.registry().head().to_string());
    let (_, p1) = get(&app, "/v1/orgs/acme/former-members?limit=1").await;
    assert_eq!(p1["former_members"].as_array().map(Vec::len), Some(1));
    let next = p1["next"].as_str().expect("next").to_owned();
    let (_, p2) = get(
        &app,
        &format!("/v1/orgs/acme/former-members?limit=1&after={next}"),
    )
    .await;
    assert_eq!(p2["former_members"][0]["user_id"], "alice");
    let (st, _) = get(&app, "/v1/orgs/acme/former-members?limit=500").await;
    assert_eq!(st, StatusCode::OK, "clamped, not refused");
    for (uri, code) in [
        ("/v1/orgs/acme/former-members?limit=0", "bad_limit"),
        ("/v1/orgs/acme/former-members?after=nope", "bad_cursor"),
        ("/v1/orgs/alice/former-members", "not_an_organisation"),
        ("/v1/orgs/nobody/former-members", "not_an_organisation"),
        ("/v1/orgs/a%20b/former-members", "invalid_user_id"),
    ] {
        let (_, body) = get(&app, uri).await;
        assert_eq!(body["code"], code, "{uri}: {body}");
    }
}

/// FTR-034 R-5.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn former_members_route_is_refused_on_a_mirror() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let _ = acme_with(&tr, &db, &["alice"]).await;
    let reg = tr.registry();
    let app = router(ApiState::new(
        std::sync::Arc::new(sigillr_api::SnapshotSource::for_tests(
            reg.reader().clone(),
            std::sync::Arc::new(sigillr_model::SystemClock),
            "https://upstream.example",
            now(),
        )),
        reg.reader().clone(),
        std::sync::Arc::new(sigillr_api::health::AlwaysReady),
    ));
    let (st, body) = get(&app, "/v1/orgs/acme/former-members").await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "not_served_by_a_mirror");
}

fn pb_former(p: &pb::FormerMembersPage) -> Value {
    serde_json::json!({
        "former_members": p.former_members.iter().map(|f| serde_json::json!({
            "user_id": f.user_id, "from": pb_time(&f.from), "to": pb_time(&f.to), "how": f.how,
            "reason": f.reason, "vouched_until": pb_time(&f.vouched_until),
        })).collect::<Vec<_>>(),
        "next": p.next,
        "registry_commit": p.registry_commit,
    })
}

/// FTR-034 R-5.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn former_members_grpc_matches_rest() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (ix, app) = acme_with(&tr, &db, &["alice", "bob"]).await;
    end_membership(
        &tr,
        "alice",
        "member-leave",
        now() + time::Duration::seconds(1),
    );
    set_status(&tr, "bob", sigillr_model::IdentityStatus::Retired);
    ix.apply(tr.registry().reader(), tr.registry().head())
        .await
        .expect("apply");
    let mut client = LookupClient::new(app.clone());
    for limit in [None, Some(1)] {
        let uri = match limit {
            Some(l) => format!("/v1/orgs/acme/former-members?limit={l}"),
            None => "/v1/orgs/acme/former-members".to_owned(),
        };
        let (st, rest) = get(&app, &uri).await;
        assert_eq!(st, StatusCode::OK, "{rest}");
        let grpc = client
            .list_former_members(pb::ListFormerMembersRequest {
                org: "acme".to_owned(),
                after: None,
                limit,
            })
            .await
            .expect("ListFormerMembers")
            .into_inner();
        assert_eq!(pb_former(&grpc), rest);
    }
    let err = client
        .list_former_members(pb::ListFormerMembersRequest {
            org: "alice".to_owned(),
            after: None,
            limit: None,
        })
        .await
        .expect_err("not an organisation");
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert_eq!(code_of(&err), "not_an_organisation");
}

/// FTR-034 R-5, FTR-036 R-1: the JSON object of a former member has exactly six keys.
#[test]
fn former_members_answer_holds_no_other_field() {
    let f = sigillr_api::answer::FormerMember {
        user_id: "alice".into(),
        from: now(),
        to: now(),
        how: "left".into(),
        reason: "left".into(),
        vouched_until: now(),
    };
    let v = serde_json::to_value(&f).expect("json");
    let mut keys: Vec<&str> = v
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["from", "how", "reason", "to", "user_id", "vouched_until"]
    );
    let page = sigillr_api::answer::FormerMembersPage {
        former_members: vec![f],
        next: None,
        registry_commit: "0".repeat(40),
    };
    let v = serde_json::to_value(&page).expect("json");
    let mut keys: Vec<&str> = v
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["former_members", "next", "registry_commit"]);
}

// ---- FTR-036 ----

/// Removes `member` from `acme` with `reason` and, when given, `effective_from`.
fn remove_with(
    tr: &TempRegistry,
    member: &str,
    reason: &'static str,
    effective_from: Option<OffsetDateTime>,
    at: OffsetDateTime,
) {
    let m = uid(member);
    tr.registry()
        .commit(&uid("acme"), at, move |e| {
            let mut r = e.identity().expect("acme").clone();
            r.members.retain(|x| *x != m);
            e.put_identity(r)?;
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            d.insert("reason", reason);
            if let Some(t) = effective_from {
                d.insert(
                    "effective_from",
                    sigillr_model::format::rfc3339(t).expect("rfc3339"),
                );
            }
            e.push_op(OpKind::new_static("member-remove"), By::User, None, d)?;
            Ok(())
        })
        .expect("remove");
}

/// Lists `member` in `acme` again with a member-add op.
fn readd(tr: &TempRegistry, member: &str, at: OffsetDateTime) {
    let m = uid(member);
    tr.registry()
        .commit(&uid("acme"), at, move |e| {
            let mut r = e.identity().expect("acme").clone();
            r.members.push(m.clone());
            r.members.sort();
            e.put_identity(r)?;
            let mut d = Mapping::new();
            d.insert("member", m.as_str());
            e.push_op(OpKind::new_static("member-add"), By::User, None, d)?;
            Ok(())
        })
        .expect("add");
}

fn rfc(t: OffsetDateTime) -> Value {
    Value::String(sigillr_model::format::rfc3339(t).expect("rfc3339"))
}

/// FTR-036 R-1: the former-members answer carries each span's reason and the time until which
/// the organisation vouched.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn former_members_answer_shows_reason_and_vouched_until() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (ix, app) = acme_with(&tr, &db, &["alice", "bob", "carol"]).await;
    let t = now();
    let cause = t - time::Duration::seconds(30);
    remove_with(
        &tr,
        "alice",
        "for_cause",
        Some(cause),
        t + time::Duration::seconds(1),
    );
    end_membership(&tr, "bob", "member-remove", t + time::Duration::seconds(2));
    end_membership(&tr, "carol", "member-leave", t + time::Duration::seconds(3));
    ix.apply(tr.registry().reader(), tr.registry().head())
        .await
        .expect("apply");
    let (st, body) = get(&app, "/v1/orgs/acme/former-members").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let f = &body["former_members"];
    assert_eq!(f[0]["user_id"], "carol");
    assert_eq!(f[0]["reason"], "left");
    assert_eq!(f[0]["vouched_until"], f[0]["to"]);
    assert_eq!(f[1]["user_id"], "bob");
    assert_eq!(f[1]["reason"], "removed", "an op without a reason");
    assert_eq!(f[1]["vouched_until"], f[1]["to"]);
    assert_eq!(f[2]["user_id"], "alice");
    assert_eq!(f[2]["how"], "removed");
    assert_eq!(f[2]["reason"], "for_cause");
    assert_eq!(f[2]["vouched_until"], rfc(cause));
    assert_eq!(f[2]["to"], rfc(t + time::Duration::seconds(1)));
}

/// `acme` with alice removed for cause and listed again, bob left, carol current.
async fn spans_world(tr: &TempRegistry, db: &TestDb) -> (Index, Router, OffsetDateTime) {
    let (ix, app) = acme_with(tr, db, &["alice", "bob", "carol"]).await;
    let t = now();
    remove_with(
        tr,
        "alice",
        "for_cause",
        Some(t - time::Duration::seconds(10)),
        t + time::Duration::seconds(1),
    );
    readd(tr, "alice", t + time::Duration::seconds(2));
    end_membership(tr, "bob", "member-leave", t + time::Duration::seconds(3));
    ix.apply(tr.registry().reader(), tr.registry().head())
        .await
        .expect("apply");
    (ix, app, t)
}

/// FTR-036 R-5: the spans route answers the current membership and every ended span, with the
/// organisation's status, the commit and the cache headers.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn membership_spans_route_answers_current_and_former() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (_ix, app, t) = spans_world(&tr, &db).await;
    let r = app
        .clone()
        .oneshot(
            Request::get("/v1/orgs/ACME/members/Alice/spans")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(r.status(), StatusCode::OK);
    let head = tr.registry().head().to_string();
    assert_eq!(r.headers()["sigillr-registry-commit"], head.as_str());
    assert!(
        r.headers()["cache-control"]
            .to_str()
            .expect("ascii")
            .starts_with("public, max-age=")
    );
    let bytes = r.into_body().collect().await.expect("body").to_bytes();
    let a: Value = serde_json::from_slice(&bytes).expect("json");
    assert_eq!(a["org_user_id"], "acme");
    assert_eq!(a["org_status"], "active");
    assert_eq!(a["user_id"], "alice");
    assert_eq!(a["current"]["since"], rfc(t + time::Duration::seconds(2)));
    assert_eq!(a["current"]["admin"], false);
    assert_eq!(a["spans"].as_array().map(Vec::len), Some(1));
    assert_eq!(a["spans"][0]["how"], "removed");
    assert_eq!(a["spans"][0]["reason"], "for_cause");
    assert_eq!(a["spans"][0]["to"], rfc(t + time::Duration::seconds(1)));
    assert_eq!(
        a["spans"][0]["vouched_until"],
        rfc(t - time::Duration::seconds(10))
    );
    assert_eq!(a["truncated"], false);
    assert_eq!(a["registry_commit"], head.as_str());
    assert!(a["instance"].as_str().is_some_and(|i| !i.is_empty()));
    assert!(a.get("mirror").is_none());
    let (_, bob) = get(&app, "/v1/orgs/acme/members/bob/spans").await;
    assert_eq!(bob["current"], Value::Null);
    assert_eq!(bob["spans"][0]["reason"], "left");
    let (_, carol) = get(&app, "/v1/orgs/acme/members/carol/spans").await;
    assert!(carol["current"].is_object());
    assert_eq!(carol["spans"], serde_json::json!([]));
    // Never a member: 200 with nothing.
    let (st, nobody) = get(&app, "/v1/orgs/acme/members/nobody/spans").await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(nobody["current"], Value::Null);
    assert_eq!(nobody["spans"], serde_json::json!([]));
}

fn pb_spans(r: &pb::MembershipSpansReply) -> Value {
    serde_json::json!({
        "org_user_id": r.org_user_id,
        "org_status": r.org_status,
        "user_id": r.user_id,
        "current": r.current.as_ref().map(|c| serde_json::json!({
            "since": pb_time(&c.since), "admin": c.admin,
        })),
        "spans": r.spans.iter().map(|s| serde_json::json!({
            "from": pb_time(&s.from), "to": pb_time(&s.to), "how": s.how,
            "reason": s.reason, "vouched_until": pb_time(&s.vouched_until),
        })).collect::<Vec<_>>(),
        "truncated": r.truncated,
        "registry_commit": r.registry_commit,
        "cache_max_age": r.cache_max_age_seconds,
        "instance": r.instance,
    })
}

/// FTR-036 R-5: the MembershipSpans rpc answers as the REST route, errors included.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn membership_spans_grpc_matches_rest() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (_ix, app, _) = spans_world(&tr, &db).await;
    let mut client = LookupClient::new(app.clone());
    for who in ["alice", "bob", "carol", "nobody"] {
        let (_, mut rest) = get(&app, &format!("/v1/orgs/acme/members/{who}/spans")).await;
        rest.as_object_mut().expect("object").remove("checked_at");
        let grpc = client
            .membership_spans(pb::MembershipSpansRequest {
                org: "acme".to_owned(),
                user_id: who.to_owned(),
            })
            .await
            .expect("MembershipSpans")
            .into_inner();
        assert!(grpc.checked_at.is_some());
        assert_eq!(pb_spans(&grpc), rest, "{who}");
    }
    let err = client
        .membership_spans(pb::MembershipSpansRequest {
            org: "alice".to_owned(),
            user_id: "bob".to_owned(),
        })
        .await
        .expect_err("not an organisation");
    assert_eq!(err.code(), tonic::Code::NotFound);
    assert_eq!(code_of(&err), "not_an_organisation");
}

/// FTR-036 R-5: an unknown identity or a person as the organisation is `404
/// not_an_organisation`; a malformed user_id is `400 invalid_user_id`; an organisation that is
/// no longer active still answers, with its status.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn membership_spans_unknown_org_is_not_found() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (ix, app) = acme_with(&tr, &db, &["alice"]).await;
    for (uri, status, code) in [
        (
            "/v1/orgs/nobody/members/alice/spans",
            StatusCode::NOT_FOUND,
            "not_an_organisation",
        ),
        (
            "/v1/orgs/alice/members/alice/spans",
            StatusCode::NOT_FOUND,
            "not_an_organisation",
        ),
        (
            "/v1/orgs/a%20b/members/alice/spans",
            StatusCode::BAD_REQUEST,
            "invalid_user_id",
        ),
        (
            "/v1/orgs/acme/members/a%20b/spans",
            StatusCode::BAD_REQUEST,
            "invalid_user_id",
        ),
    ] {
        let (st, body) = get(&app, uri).await;
        assert_eq!(st, status, "{uri}: {body}");
        assert_eq!(body["code"], code, "{uri}: {body}");
    }
    set_status(&tr, "acme", sigillr_model::IdentityStatus::Disabled);
    ix.apply(tr.registry().reader(), tr.registry().head())
        .await
        .expect("apply");
    let (st, body) = get(&app, "/v1/orgs/acme/members/alice/spans").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["org_status"], "disabled");
}

/// FTR-036 R-5, B-044: the spans answer holds only the fields the contract names, a span only
/// its five.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn membership_spans_answer_holds_no_other_field() {
    let tr = TempRegistry::new();
    let db = TestDb::new();
    let (_ix, app, _) = spans_world(&tr, &db).await;
    let (_, a) = get(&app, "/v1/orgs/acme/members/alice/spans").await;
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().expect("object").keys().cloned().collect();
        k.sort_unstable();
        k
    };
    assert_eq!(
        keys(&a),
        [
            "cache_max_age",
            "checked_at",
            "current",
            "instance",
            "org_status",
            "org_user_id",
            "registry_commit",
            "spans",
            "truncated",
            "user_id"
        ]
    );
    assert_eq!(keys(&a["current"]), ["admin", "since"]);
    assert_eq!(
        keys(&a["spans"][0]),
        ["from", "how", "reason", "to", "vouched_until"]
    );
}

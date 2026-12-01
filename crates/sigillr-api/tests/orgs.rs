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

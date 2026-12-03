//! FEAT-048: sign-up rate limits, impersonation reports and name-refusal appeals, over the real
//! listener and the binary's service. Needs PostgreSQL: `make test-pg`.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::process::Command;
use std::time::Duration;

use serde_json::json;
use sigillr_api::ratelimit::ManualMonotonic;
use sigillr_model::names::{Field, fold};
use support::{CertClient, Options, TestServer};

/// A second local client (the whole of 127.0.0.0/8 is local on Linux).
const OTHER: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
/// A user_id the rules refuse for one rule only: a mail domain after "at".
const REFUSED: &str = "555-123-4567";
/// A pseudonym the rules refuse as a phone number.
const REFUSED_PSEUDONYM: &str = "call me on +44 20 7946 0958";

async fn sign_up(client: &CertClient, user_id: &str) -> support::client::Answer {
    client
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await
}

async fn appeal(client: &CertClient, kind: &str, value: &str) -> support::client::Answer {
    client
        .post_json(
            "/v1/appeals",
            json!({ "kind": kind, "value": value, "note": "my real name" }),
        )
        .await
}

/// The `code` of a `Problem` body.
fn code(a: &support::client::Answer) -> String {
    a.json()["code"].as_str().unwrap_or_default().to_owned()
}

/// `sigillr moderation <args>` against `server`'s databases: (exit code, stdout, stderr).
fn moderation(server: &TestServer, args: &[&str]) -> (Option<i32>, String, String) {
    let v = server.vars();
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .arg("moderation")
    .args(args)
    .env(
        "SIGILLR_PRIVATE_DATABASE_URL",
        &v["SIGILLR_PRIVATE_DATABASE_URL"],
    )
    .env(
        "SIGILLR_INDEX_DATABASE_URL",
        &v["SIGILLR_INDEX_DATABASE_URL"],
    )
    .output()
    .expect("run sigillr moderation");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Files an appeal and has a maintainer uphold it with the CLI; returns (id, token).
async fn upheld(server: &TestServer, kind: &str, value: &str) -> (String, String) {
    let res = appeal(&server.client(None), kind, value).await;
    assert_eq!(res.status, 201, "{}", res.body);
    let body = res.json();
    let id = body["appeal_id"].as_str().expect("id").to_owned();
    let token = body["token"].as_str().expect("token").to_owned();
    let (rc, out, err) = moderation(
        server,
        &["appeals", "resolve", &id, "--outcome", "upheld", "--yes"],
    );
    assert_eq!(rc, Some(0), "{out}{err}");
    (id, token)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn signup_rate_limited() {
    let clock = ManualMonotonic::new();
    let server = TestServer::start_with_env(
        Options {
            monotonic: Some(clock.clone()),
            ..Options::default()
        },
        &[("SIGILLR_LIMIT_SIGNUP", "2/3600")],
    )
    .await;
    let (s1, s2, s3) = (
        server.client(Some("s1")),
        server.client_from(Some("s2"), OTHER),
        server.client(Some("s3")),
    );
    // Showing the form is not counted.
    for _ in 0..3 {
        assert_eq!(s1.get("/signup").await.status, 200);
    }
    // Every attempt counts, the refused one too.
    assert_eq!(sign_up(&s1, "rate-a").await.status, 201);
    let res = sign_up(&s1, "rate-b").await;
    assert_eq!(res.status, 409, "the key is bound already: {}", res.body);
    let res = sign_up(&s3, "rate-c").await;
    assert_eq!(res.status, 429, "{}", res.body);
    assert_eq!(res.retry_after.as_deref(), Some("3600"));
    assert_eq!(code(&res), "rate_limited");
    assert_eq!(res.json()["status"], 429);
    assert!(
        server.owner_of(&fp(&server, "s3")).is_none(),
        "nothing was committed"
    );

    // Another client is not limited by the first.
    assert_eq!(sign_up(&s2, "rate-d").await.status, 201);

    // Inside the window the refusal holds, with the time left; after it, the client may again.
    clock.advance(Duration::from_secs(3000));
    let res = sign_up(&s3, "rate-c").await;
    assert_eq!(res.status, 429);
    assert_eq!(res.retry_after.as_deref(), Some("600"));
    clock.advance(Duration::from_secs(600));
    assert_eq!(sign_up(&s3, "rate-c").await.status, 201);
}

/// The fingerprint of fixture `name`'s certificate.
fn fp(_server: &TestServer, name: &str) -> sigillr_model::Fingerprint {
    support::TestCa::fingerprint(name)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn report_unknown_target_404() {
    let server = TestServer::start().await;
    let anonymous = server.client(None);
    for target in ["nobody-9", "Not A User Id!"] {
        let res = anonymous
            .post_json(
                "/v1/reports",
                json!({ "target": target, "reason": "impersonation" }),
            )
            .await;
        assert_eq!(res.status, 404, "{target}: {}", res.body);
        assert_eq!(code(&res), "not_found");
    }
    let res = anonymous
        .post_json(
            "/v1/reports",
            json!({ "target": "nobody-9", "reason": "spam" }),
        )
        .await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(code(&res), "invalid_reason");
    let rows = server
        .service
        .private
        .moderation()
        .list_reports(None)
        .await
        .unwrap();
    assert!(rows.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn report_note_with_email_refused() {
    let server = TestServer::start().await;
    assert_eq!(
        sign_up(&server.client(Some("s1")), "alice-1").await.status,
        201
    );
    let anonymous = server.client(None);
    for note in [
        "write to me at jane@example.com".to_owned(),
        "call +44 20 7946 0958".to_owned(),
        "x".repeat(501),
    ] {
        let res = anonymous
            .post_json(
                "/v1/reports",
                json!({ "target": "alice-1", "reason": "impersonation", "note": note }),
            )
            .await;
        assert_eq!(res.status, 400, "{}", res.body);
        assert_eq!(code(&res), "note_rejected");
        assert!(res.json()["detail"].as_str().unwrap().contains("remove"));
    }
    let rows = server
        .service
        .private
        .moderation()
        .list_reports(None)
        .await
        .unwrap();
    assert!(rows.is_empty(), "nothing was stored");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn impersonation_report_recorded_without_pii() {
    let server = TestServer::start().await;
    assert_eq!(
        sign_up(&server.client(Some("s1")), "alice-1").await.status,
        201
    );
    // The reporter presents a certificate and connects from 127.0.0.2: neither is kept.
    let reporter = server.client_from(Some("s2"), OTHER);
    let res = reporter
        .post_json(
            "/v1/reports",
            json!({ "target": "Alice-1", "reason": "impersonation", "note": "uses my project's name" }),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let id = res.json()["report_id"].as_str().expect("id").to_owned();

    let rows = server
        .service
        .private
        .moderation()
        .list_reports(None)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r.id.to_string(), id);
    assert_eq!(r.target.as_str(), "alice-1");
    assert_eq!(r.reason.as_str(), "impersonation");
    assert_eq!(r.created_day, support::server::START.date());
    assert_eq!(r.note.as_deref(), Some("uses my project's name"));

    // Every column is on the allowed list, and no stored value holds the address or anything
    // of the reporter's certificate.
    let pool = sigillr_pg::pool(
        &secrecy::SecretString::from(server.db().url().to_owned()),
        &sigillr_pg::DbTls::Off,
        sigillr_pg::PoolOptions {
            name: "private store",
            max_size: 1,
            search_path: sigillr_pg::SearchPath::Startup("sigillr_private,pg_catalog"),
        },
    )
    .expect("pool");
    let client = pool.get().await.expect("connect");
    let cols: Vec<String> = client
        .query(
            "SELECT column_name::text FROM information_schema.columns \
             WHERE table_schema = 'sigillr_private' AND table_name = 'abuse_reports' \
             ORDER BY ordinal_position",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let allowed = [
        "report_id",
        "target",
        "reason",
        "note",
        "created_day",
        "status",
        "decided_day",
        "decision_note",
        "audited",
    ];
    assert_eq!(cols, allowed, "abuse_reports' columns");
    let row: String = client
        .query_one(
            "SELECT row_to_json(r)::text FROM sigillr_private.abuse_reports r",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let s2 = fp(&server, "s2").to_string();
    for leak in ["127.0.0.2", "127.0.0.1", s2.as_str(), "s2"] {
        assert!(!row.contains(leak), "the report holds {leak:?}: {row}");
    }

    // Nothing reached git.
    assert!(server.files_containing("impersonation").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn appeal_for_acceptable_name_is_409() {
    let server = TestServer::start().await;
    let anonymous = server.client(None);
    for (kind, value) in [("user_id", "fine-name-1"), ("pseudonym", "Alice Example")] {
        let res = appeal(&anonymous, kind, value).await;
        assert_eq!(res.status, 409, "{value}: {}", res.body);
        assert_eq!(code(&res), "not_refused");
    }
    let res = appeal(&anonymous, "email", REFUSED).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(code(&res), "invalid_kind");
    let res = appeal(&anonymous, "user_id", &"a".repeat(129)).await;
    assert_eq!(res.status, 400, "{}", res.body);
    assert_eq!(code(&res), "too_long");
    assert!(
        server
            .service
            .private
            .moderation()
            .list_appeals(None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn appeal_for_reused_user_id_is_422() {
    let server = TestServer::start().await;
    let anonymous = server.client(None);
    // The user_id grammar and hidden characters are never overridden.
    for value in ["bad_name", "zero\u{200b}width"] {
        let res = appeal(&anonymous, "user_id", value).await;
        assert_eq!(res.status, 422, "{value:?}: {}", res.body);
        assert_eq!(code(&res), "not_appealable");
        assert_eq!(
            res.json()["reason"],
            "rule_never_overridden",
            "{}",
            res.body
        );
    }
    // Once an upheld value is registered, the user_id belongs to an identity: never reused.
    upheld(&server, "user_id", REFUSED).await;
    assert_eq!(
        sign_up(&server.client(Some("s1")), REFUSED).await.status,
        201
    );
    let res = appeal(&anonymous, "user_id", REFUSED).await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(code(&res), "not_appealable");
    assert_eq!(res.json()["reason"], "user_id_never_reused", "{}", res.body);
}

/// The person's decision (2026-11-30): a value more than one rule refuses cannot be appealed,
/// since an upheld appeal overrides one rule only and the value could never be registered.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn appeal_refused_by_several_rules_is_422() {
    let server = TestServer::start().await;
    let anonymous = server.client(None);
    // Refused as an address written out, and again for the mail domain after "dot". The first
    // refusal is email-like, which no appeal overrides (DEF-038), so that is what it answers.
    let res = appeal(&anonymous, "user_id", "jane-at-example-dot-com").await;
    assert_eq!(res.status, 422, "{}", res.body);
    assert_eq!(code(&res), "not_appealable");
    assert_eq!(
        res.json()["reason"],
        "rule_never_overridden",
        "{}",
        res.body
    );
    assert!(
        server
            .service
            .private
            .moderation()
            .list_appeals(None)
            .await
            .unwrap()
            .is_empty(),
        "nothing was stored"
    );
    // A value one rule refuses is still appealable.
    assert_eq!(appeal(&anonymous, "user_id", REFUSED).await.status, 201);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn upheld_appeal_allows_registration_once() {
    let server = TestServer::start().await;
    let (s1, s2, s3) = (
        server.client(Some("s1")),
        server.client(Some("s2")),
        server.client(Some("s3")),
    );
    let with = |user_id: &str| {
        support::with_ack(json!({ "user_id": user_id, "pseudonym": REFUSED_PSEUDONYM }))
    };
    // Refused before any appeal.
    let res = s1.post_json("/signup", with("jane-1")).await;
    assert_eq!(res.status, 422, "{}", res.body);

    upheld(&server, "pseudonym", REFUSED_PSEUDONYM).await;
    let m = server.service.private.moderation();
    assert!(
        m.allowance(Field::Pseudonym, &fold(REFUSED_PSEUDONYM))
            .await
            .unwrap()
            .is_some()
    );
    // Allowed once, through the registry's own check at the commit.
    let res = s1.post_json("/signup", with("jane-1")).await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert!(
        !server.files_containing("+44 20 7946 0958").is_empty(),
        "the pseudonym is in the registry"
    );
    assert!(
        m.allowance(Field::Pseudonym, &fold(REFUSED_PSEUDONYM))
            .await
            .unwrap()
            .is_none(),
        "the allowance is spent"
    );
    // A second sign-up with the same value is refused again.
    let res = s2.post_json("/signup", with("jane-2")).await;
    assert_eq!(res.status, 422, "{}", res.body);
    // An allowance overrides only the rule it was granted for.
    upheld(&server, "user_id", REFUSED).await;
    let res = s3
        .post_json(
            "/signup",
            support::with_ack(json!({ "user_id": "jane@gmail.com" })),
        )
        .await;
    assert_eq!(res.status, 422, "{}", res.body);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn refusal_appeal_recorded() {
    let server = TestServer::start().await;
    let s1 = server.client(Some("s1"));
    // The sign-up refuses the user_id, as an email address.
    let res = sign_up(&s1, REFUSED).await;
    assert_eq!(res.status, 422, "{}", res.body);

    // The refused person appeals, anonymously.
    let anonymous = server.client(None);
    let res = appeal(&anonymous, "user_id", REFUSED).await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert_eq!(res.cache_control.as_deref(), Some("no-store"));
    let body = res.json();
    let id = body["appeal_id"].as_str().expect("id").to_owned();
    let token = body["token"].as_str().expect("token").to_owned();
    assert!(body["notice"].as_str().unwrap().contains("Keep this token"));

    let status = |t: String| {
        let anonymous = server.client(None);
        let path = format!("/v1/appeals/{id}");
        async move {
            anonymous
                .get_json_with(&path, "authorization", &format!("Bearer {t}"))
                .await
        }
    };
    let res = status(token.clone()).await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert_eq!(res.json()["status"], "open");
    let row = server
        .service
        .private
        .moderation()
        .appeal(id.parse().unwrap())
        .await
        .unwrap()
        .expect("the appeal row");
    assert_eq!(row.value, REFUSED);
    assert_eq!(row.refusal_code, "phone_number");
    // A wrong token reads nothing.
    let res = status("0".repeat(64)).await;
    assert_eq!(res.status, 404, "{}", res.body);

    // A maintainer reviews and upholds it; without --yes nothing changes.
    let (rc, out, _) = moderation(&server, &["appeals", "list", "--status", "open"]);
    assert_eq!(rc, Some(0));
    assert!(out.contains(&id), "{out}");
    let (rc, _, err) = moderation(&server, &["appeals", "resolve", &id, "--outcome", "upheld"]);
    assert_eq!(rc, Some(1));
    assert!(err.contains("permanently"), "{err}");
    assert_eq!(status(token.clone()).await.json()["status"], "open");
    let (rc, out, err) = moderation(
        &server,
        &[
            "appeals",
            "resolve",
            &id,
            "--outcome",
            "upheld",
            "--note",
            "a real handle",
            "--yes",
        ],
    );
    assert_eq!(rc, Some(0), "{out}{err}");
    let res = status(token).await;
    assert_eq!(res.json()["status"], "upheld");
    assert_eq!(res.json()["decision_note"], "a real handle");

    // Registering the value now passes, the commit too.
    let res = sign_up(&s1, REFUSED).await;
    assert_eq!(res.status, 201, "{}", res.body);
    assert!(server.owner_of(&fp(&server, "s1")).is_some());
}

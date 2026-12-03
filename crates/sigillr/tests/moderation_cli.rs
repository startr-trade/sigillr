//! FEAT-048 R-3: `sigillr moderation` lists, shows and decides reports and appeals against the
//! service's databases, and leaves the audit to the service. Needs PostgreSQL: `make test-pg`.

mod support;

use std::process::Command;

use serde_json::json;
use support::TestServer;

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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn moderation_cli_resolves_appeal_and_report() {
    let server = TestServer::start().await;
    let res = server
        .client(Some("s1"))
        .post_json(
            "/signup",
            support::with_ack(json!({ "user_id": "alice-1" })),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let anonymous = server.client(None);
    let res = anonymous
        .post_json(
            "/v1/reports",
            json!({ "target": "alice-1", "reason": "impersonation", "note": "copies my name" }),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let report = res.json()["report_id"].as_str().unwrap().to_owned();
    let res = anonymous
        .post_json(
            "/v1/appeals",
            json!({ "kind": "user_id", "value": "555-123-4567" }),
        )
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    let appeal = res.json()["appeal_id"].as_str().unwrap().to_owned();

    // Listing and showing.
    let (rc, out, err) = moderation(&server, &["reports", "list", "--status", "open"]);
    assert_eq!(rc, Some(0), "{err}");
    assert!(out.contains(&report) && out.contains("alice-1"), "{out}");
    let (rc, out, _) = moderation(&server, &["reports", "show", &report]);
    assert_eq!(rc, Some(0));
    assert!(
        out.contains("copies my name") && out.contains("status: open"),
        "{out}"
    );
    let (rc, out, _) = moderation(&server, &["appeals", "list"]);
    assert_eq!(rc, Some(0));
    assert!(
        out.contains(&appeal) && out.contains("phone_number"),
        "{out}"
    );
    let (rc, out, _) = moderation(&server, &["appeals", "show", &appeal]);
    assert_eq!(rc, Some(0));
    assert!(out.contains("value: 555-123-4567"), "{out}");

    // Deciding.
    let (rc, out, err) = moderation(
        &server,
        &[
            "reports",
            "resolve",
            &report,
            "--outcome",
            "dismissed",
            "--note",
            "a fan page",
        ],
    );
    assert_eq!(rc, Some(0), "{out}{err}");
    let (rc, _, err) = moderation(
        &server,
        &["appeals", "resolve", &appeal, "--outcome", "upheld"],
    );
    assert_eq!(rc, Some(1), "upheld asks for --yes");
    assert!(err.contains("--yes"), "{err}");
    let (rc, out, err) = moderation(
        &server,
        &["appeals", "resolve", &appeal, "--outcome", "rejected"],
    );
    assert_eq!(rc, Some(0), "{out}{err}");
    let (rc, out, _) = moderation(&server, &["reports", "list", "--status", "dismissed"]);
    assert_eq!(rc, Some(0));
    assert!(out.contains(&report), "{out}");
    let (rc, out, _) = moderation(&server, &["appeals", "show", &appeal]);
    assert_eq!(rc, Some(0));
    assert!(out.contains("status: rejected"), "{out}");

    // A decision is final; an unknown or malformed id is refused.
    let (rc, _, err) = moderation(
        &server,
        &["reports", "resolve", &report, "--outcome", "upheld"],
    );
    assert_eq!(rc, Some(1), "{err}");
    let (rc, _, _) = moderation(
        &server,
        &["reports", "show", "00000000-0000-0000-0000-000000000000"],
    );
    assert_eq!(rc, Some(1));
    let (rc, _, _) = moderation(&server, &["appeals", "show", "not-an-id"]);
    assert_eq!(rc, Some(1));

    // The CLI emitted nothing: both decisions wait for the service's audit job.
    let pending = server
        .service
        .private
        .moderation()
        .unaudited()
        .await
        .unwrap();
    assert_eq!(pending.len(), 2, "{pending:?}");
    sigillr_account::moderation::audit_decisions(&server.service.account)
        .await
        .unwrap();
    assert!(
        server
            .service
            .private
            .moderation()
            .unaudited()
            .await
            .unwrap()
            .is_empty()
    );

    // Without its database settings it is a configuration error.
    let out = Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(["moderation", "reports", "list"])
    .env_remove("SIGILLR_PRIVATE_DATABASE_URL")
    .env_remove("SIGILLR_PRIVATE_DATABASE_URL_FILE")
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(78));
}

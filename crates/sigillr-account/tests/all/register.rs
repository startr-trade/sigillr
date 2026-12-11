//! `register` over a real registry and index (FEAT-016 T7, R-1). Needs PostgreSQL, as
//! `make test-pg` does (`SIGILLR_TEST_DATABASE_URL` or a container runtime).

mod support;

use sigillr_account::{SignUp, SignUpError, register};
use sigillr_model::{Issuer, KeyStatus, KeyUsage, Proofing};
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use support::{Env, chain};

fn form(user_id: &str) -> SignUp {
    SignUp {
        user_id: user_id.to_owned(),
        pseudonym: None,
        notice: Some(sigillr_account::NoticeAck::of(
            &sigillr_account::notice::CURRENT,
        )),
    }
}

/// Every blob of the registry's head tree, as text.
fn all_files(env: &Env) -> String {
    let out = run_tool(
        std::process::Command::new("git")
            .args(["--git-dir"])
            .arg(&env.tr.config().path)
            .args(["log", "-p", "--all", "--format=%B"]),
        TOOL_TIMEOUT,
    )
    .expect("git log");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_binds_self_signed_key_without_subject() {
    let env = Env::new().await;
    let cert = env.checked("s1").await;
    let fp = cert.cert.fingerprint;
    let done = sigillr_account::register_published(
        &env.deps,
        cert,
        SignUp {
            user_id: "alice-1".into(),
            pseudonym: Some("Alice".into()),
            notice: Some(sigillr_account::NoticeAck::of(
                &sigillr_account::notice::CURRENT,
            )),
        },
    )
    .await
    .expect("registered");
    assert_eq!(done.user_id.as_str(), "alice-1");
    assert_eq!(env.deps.registry.head(), done.commit);

    // read-your-writes: the index answers at once
    let (answer, _) = env.deps.index.key(&fp).await.expect("index");
    let answer = answer.expect("bound");
    assert_eq!(answer.identity.record.user_id, done.user_id);
    assert_eq!(answer.identity.record.proofing, Proofing::SelfAsserted);
    assert_eq!(answer.key.usage, KeyUsage::Login);
    assert_eq!(answer.key.issuer, Issuer::SelfSigned);
    assert_eq!(answer.key.status, KeyStatus::Active);

    let files = all_files(&env);
    assert!(files.contains("self-signed"), "{files}");
    assert!(!files.contains("Sigillr Fixture Person One"));
    // and the login check now passes
    let who = env
        .login
        .login(Some(&chain("s1")), None)
        .await
        .expect("login");
    assert_eq!(who.user_id, done.user_id);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_refuses_taken_user_id() {
    let env = Env::new().await;
    register(&env.deps, env.checked("s1").await, form("taken"))
        .await
        .expect("first");
    let head = env.deps.registry.head();
    let err = register(&env.deps, env.checked("s2").await, form("taken"))
        .await
        .expect_err("second");
    assert!(matches!(err, SignUpError::UserIdTaken), "{err:?}");
    assert_eq!(env.deps.registry.head(), head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_refuses_bound_key() {
    let env = Env::new().await;
    register(&env.deps, env.checked("s1").await, form("first"))
        .await
        .expect("first");
    let head = env.deps.registry.head();
    // FTR-022: while held provisional, the key answers `KeyHeld`; once published, the index's
    // `AlreadyBound`.
    let err = register(&env.deps, env.checked("s1").await, form("second"))
        .await
        .expect_err("second");
    assert!(matches!(err, SignUpError::KeyHeld), "{err:?}");
    assert_eq!(env.deps.registry.head(), head);
    let fp = env.checked("s1").await.cert.fingerprint;
    sigillr_account::provisional::publish_with(&env.deps, &fp, false, || Ok(()))
        .await
        .expect("published");
    let head = env.deps.registry.head();
    let err = register(&env.deps, env.checked("s1").await, form("second"))
        .await
        .expect_err("second");
    match err {
        SignUpError::AlreadyBound { user_id } => assert_eq!(user_id.as_str(), "first"),
        other => panic!("{other:?}"),
    }
    assert_eq!(env.deps.registry.head(), head);
}

/// FTR-022: a publication whose private commit fails after the registry commit leaves the row;
/// the next attempt finds the identity at head with this very key, deletes the row, and the
/// identity is active. Without that branch the second attempt fails `UserIdTaken`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn publish_recovers_after_private_commit_failure() {
    let env = Env::new().await;
    let fp = env.checked("s1").await.cert.fingerprint;
    register(&env.deps, env.checked("s1").await, form("recover-one"))
        .await
        .expect("held");
    let failed =
        sigillr_account::provisional::publish_with(&env.deps, &fp, false, || Err(())).await;
    assert!(failed.is_err(), "the private commit failed");
    let store = env.deps.private.provisional();
    assert!(
        store.by_fingerprint(&fp).await.expect("read").is_some(),
        "the row stays"
    );
    let head = env.deps.registry.head();
    let again = sigillr_account::provisional::publish_with(&env.deps, &fp, false, || Ok(()))
        .await
        .expect("recovered");
    assert_eq!(again.user_id.as_str(), "recover-one");
    assert_eq!(env.deps.registry.head(), head, "nothing new published");
    assert!(
        store.by_fingerprint(&fp).await.expect("read").is_none(),
        "the row is gone"
    );
    let (answer, _) = env.deps.index.key(&fp).await.expect("index");
    assert!(answer.is_some(), "the identity is active");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn register_refuses_email_like_user_id() {
    let env = Env::new().await;
    let head = env.deps.registry.head();
    let err = register(
        &env.deps,
        env.checked("s1").await,
        form("alice-at-example-dot-com"),
    )
    .await
    .expect_err("refused");
    assert!(matches!(err, SignUpError::Name(_)), "{err:?}");
    assert_eq!(env.deps.registry.head(), head);
}

/// An instance reserves the user_ids its deps name (the operator's name): sign-up refuses one as
/// `Reserved` and publishes a neighbour.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn operator_name_is_reserved_at_signup() {
    let mut env = Env::new().await;
    env.deps.reserved_user_ids = vec!["acme-ops".to_owned()];
    let head = env.deps.registry.head();
    let err = register(&env.deps, env.checked("s1").await, form("Acme-Ops"))
        .await
        .expect_err("refused");
    match err {
        SignUpError::Name(r) => assert_eq!(r.reason, sigillr_model::names::Reason::Reserved),
        other => panic!("{other:?}"),
    }
    assert_eq!(env.deps.registry.head(), head);
    register(&env.deps, env.checked("s1").await, form("acme-ops-fan"))
        .await
        .expect("a different name registers");
}

/// At confirm, the reservation is read the same way as at sign-up: an upheld appeal that allows
/// `Reserved` for the name is spent when the held registration publishes. Without the instance's
/// reservation in the check the allowance would stay unspent.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn operator_name_is_reserved_at_provisional_confirm() {
    use sigillr_model::names::{self, Field};
    use sigillr_private::{AppealStatus, NewAppeal};
    let mut env = Env::new().await;
    // Held before the instance reserved the name.
    register(&env.deps, env.checked("s1").await, form("acme-ops"))
        .await
        .expect("held");
    env.deps.reserved_user_ids = vec!["acme-ops".to_owned()];
    let day = env.deps.clock.now().to_offset(time::UtcOffset::UTC).date();
    let m = env.deps.private.moderation();
    let id = m
        .insert_appeal(&NewAppeal {
            kind: Field::UserId,
            value: "acme-ops".into(),
            refusal_code: names::Reason::Reserved.code().into(),
            note: None,
            token_hash: [7; 32],
            day,
        })
        .await
        .expect("appeal");
    m.decide_appeal(id, AppealStatus::Upheld, None, day)
        .await
        .expect("upheld");
    let fp = env.checked("s1").await.cert.fingerprint;
    sigillr_account::provisional::publish_with(&env.deps, &fp, false, || Ok(()))
        .await
        .expect("published");
    let left = m
        .allowance(Field::UserId, &names::fold("acme-ops"))
        .await
        .expect("allowance");
    assert_eq!(left, None, "the allowance was spent by the publication");
}

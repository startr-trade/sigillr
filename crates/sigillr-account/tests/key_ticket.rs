//! Key tickets over a real registry, index and private store (FEAT-016 T8, R-3). Needs
//! PostgreSQL, as `make test-pg` does (`SIGILLR_TEST_DATABASE_URL` or a container runtime).

mod support;

use sigillr_account::{
    LoggedIn, SignUp, TicketError, TicketId, claim, confirm, open_ticket, register_published,
    reject,
};
use sigillr_model::{Clock, UserId};
use support::{Env, chain};
use time::Duration;

async fn signed_up(env: &Env, cert: &str, user_id: &str) -> LoggedIn {
    register_published(
        &env.deps,
        env.checked(cert).await,
        SignUp {
            user_id: user_id.to_owned(),
            pseudonym: None,
            notice: Some(sigillr_account::NoticeAck::of(
                &sigillr_account::notice::CURRENT,
            )),
        },
    )
    .await
    .expect("registered");
    env.login
        .login(Some(&chain(cert)), None)
        .await
        .expect("login")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_claim_and_confirm_binds_new_key() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-1").await;
    let (id, code) = open_ticket(&env.deps, &a).await.expect("open");
    let b = env.checked("s2").await;
    let b_fp = b.cert.fingerprint;
    // Typed in lower case with a hyphen: still the code.
    let typed = format!("{}-{}", &code.as_str()[..4], &code.as_str()[4..]).to_lowercase();
    assert_eq!(claim(&env.deps, b, id, &typed).await.expect("claim"), id);

    let listed = env
        .deps
        .private
        .key_tickets()
        .claimed_for(&a.user_id, env.clock.now())
        .await
        .expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].claimed_fp, Some(b_fp));

    let commit = confirm(&env.deps, &a, id, None).await.expect("confirm");
    assert_eq!(env.deps.registry.head(), commit);
    let (answer, _) = env.deps.index.key(&b_fp).await.expect("index");
    assert_eq!(answer.expect("bound").identity.record.user_id, a.user_id);
    let b_login = env
        .login
        .login(Some(&chain("s2")), None)
        .await
        .expect("new key logs in");
    assert_eq!(b_login.user_id, a.user_id);
    // single use
    let again = confirm(&env.deps, &a, id, None).await.expect_err("used");
    assert!(matches!(again, TicketError::NotFound), "{again:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_fifth_wrong_code_voids_it() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-2").await;
    let (id, code) = open_ticket(&env.deps, &a).await.expect("open");
    let wrong = if code.as_str() == "00000000" {
        "11111111"
    } else {
        "00000000"
    };
    for _ in 0..4 {
        let e = claim(&env.deps, env.checked("s2").await, id, wrong)
            .await
            .expect_err("wrong");
        assert!(matches!(e, TicketError::NotFound), "{e:?}");
    }
    let e = claim(&env.deps, env.checked("s2").await, id, "not a code")
        .await
        .expect_err("fifth");
    assert!(matches!(e, TicketError::TooManyAttempts), "{e:?}");
    let e = claim(&env.deps, env.checked("s2").await, id, code.as_str())
        .await
        .expect_err("void");
    assert!(matches!(e, TicketError::NotFound), "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_unknown_id_and_wrong_code_refused_alike() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-3").await;
    let (id, code) = open_ticket(&env.deps, &a).await.expect("open");
    let unknown = claim(
        &env.deps,
        env.checked("s2").await,
        TicketId::random(),
        code.as_str(),
    )
    .await
    .expect_err("unknown");
    assert!(matches!(unknown, TicketError::NotFound), "{unknown:?}");
    let other = if code.as_str() == "ZZZZZZZZ" {
        "YYYYYYYY"
    } else {
        "ZZZZZZZZ"
    };
    let wrong = claim(&env.deps, env.checked("s2").await, id, other)
        .await
        .expect_err("wrong");
    assert!(matches!(wrong, TicketError::NotFound), "{wrong:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_confirm_by_other_identity_refused() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-4").await;
    let other = signed_up(&env, "s3", "mallory-4").await;
    let (id, code) = open_ticket(&env.deps, &a).await.expect("open");
    claim(&env.deps, env.checked("s2").await, id, code.as_str())
        .await
        .expect("claim");
    let head = env.deps.registry.head();
    let e = confirm(&env.deps, &other, id, None)
        .await
        .expect_err("other");
    assert!(matches!(e, TicketError::WrongIdentity), "{e:?}");
    let e = reject(&env.deps, &other, id).await.expect_err("other");
    assert!(matches!(e, TicketError::WrongIdentity), "{e:?}");
    assert_eq!(env.deps.registry.head(), head);
    // the rightful owner may still reject it, and then nothing can confirm it
    reject(&env.deps, &a, id).await.expect("reject");
    let e = confirm(&env.deps, &a, id, None)
        .await
        .expect_err("rejected");
    assert!(matches!(e, TicketError::NotFound), "{e:?}");
    assert_eq!(env.deps.registry.head(), head);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_claim_with_bound_key_refused() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-5").await;
    signed_up(&env, "s3", "bob-5").await;
    let (id, code) = open_ticket(&env.deps, &a).await.expect("open");
    let e = claim(&env.deps, env.checked("s3").await, id, code.as_str())
        .await
        .expect_err("bound");
    assert!(matches!(e, TicketError::AlreadyBound), "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_expires() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-6").await;
    let (id, code) = open_ticket(&env.deps, &a).await.expect("open");
    env.clock.advance(Duration::minutes(10));
    let e = claim(&env.deps, env.checked("s2").await, id, code.as_str())
        .await
        .expect_err("expired");
    assert!(matches!(e, TicketError::Expired), "{e:?}");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ticket_rows_go_with_delete_user() {
    let env = Env::new().await;
    let a = signed_up(&env, "s1", "alice-7").await;
    open_ticket(&env.deps, &a).await.expect("open");
    let gone = UserId::from_registry("alice-7").expect("id");
    assert_eq!(
        env.deps.private.delete_user(&gone).await.expect("delete"),
        1
    );
}

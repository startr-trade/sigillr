//! FEAT-030: a user's key revocation that crashed between the registry commit and the grant step
//! is finished by the resume job (R-2 support). Needs PostgreSQL (`make test-pg`).

mod support;

use sigillr_account::key_revocation::{HolderReason, commit_step, resume_pending};
use sigillr_account::{LoggedIn, NoticeAck, SignUp, register_published};
use sigillr_model::{Fingerprint, KeyStatus, Proofing, UserId};
use sigillr_private::{GrantId, NewGrant, RevokeReason};
use support::{Env, NOW};
use time::Duration;

/// A registered identity (notice acknowledged) and its session with the key `s1`.
async fn signed_up(env: &Env, name: &str) -> LoggedIn {
    let checked = env.checked("s1").await;
    let fp = checked.cert.fingerprint;
    let done = register_published(
        &env.deps,
        checked,
        SignUp {
            user_id: name.into(),
            pseudonym: None,
            notice: Some(NoticeAck::of(&sigillr_account::notice::CURRENT)),
        },
    )
    .await
    .expect("registered");
    LoggedIn {
        user_id: done.user_id,
        key_fingerprint: fp,
        cert_der_sha256: [0; 32],
        cert_not_after: NOW + Duration::days(365),
        proofing: Proofing::SelfAsserted,
        auth_time: NOW,
        notices: Vec::new(),
    }
}

async fn grant(env: &Env, user: &UserId, key: &Fingerprint, client: &str) -> GrantId {
    env.deps
        .private
        .grants()
        .create(
            NewGrant {
                user_id: user.clone(),
                client_id: client.to_owned(),
                scopes: vec!["openid".to_owned()],
                login_key: *key,
                expires_at: NOW + Duration::days(30),
                resource: None,
            },
            env.deps.clock.now(),
        )
        .await
        .expect("grant")
        .id
}

fn key_status(env: &Env, user: &UserId, key: &Fingerprint) -> KeyStatus {
    let reader = env.deps.registry.reader();
    let snap = reader.snapshot(reader.head().unwrap()).unwrap();
    let dir = snap.identity(user).unwrap().expect("identity");
    dir.keys
        .into_iter()
        .find(|k| k.fingerprint == *key)
        .expect("key")
        .status
}

async fn intents(env: &Env) -> Vec<(Fingerprint, UserId)> {
    env.deps
        .private
        .pending_key_revocations()
        .older_than(env.deps.clock.now() + Duration::days(1))
        .await
        .expect("intents")
}

/// R-2: a crash after the commit (only `commit_step` ran) leaves the key revoked, its grants live
/// and the intent row; the resume job, 11 s later, ends the grants and drops the row.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn resume_pending_completes_after_crash() {
    let env = Env::new().await;
    let who = signed_up(&env, "crash-alice").await;
    let key = who.key_fingerprint;
    let grants = [
        grant(&env, &who.user_id, &key, "client-a").await,
        grant(&env, &who.user_id, &key, "client-b").await,
    ];
    commit_step(
        &env.deps,
        &who,
        &key,
        HolderReason::NoLongerUsed,
        true,
        None,
    )
    .await
    .expect("committed");
    assert_eq!(key_status(&env, &who.user_id, &key), KeyStatus::Revoked);
    assert_eq!(intents(&env).await, vec![(key, who.user_id.clone())]);
    for id in grants {
        let g = env.deps.private.grants().get(id).await.unwrap().unwrap();
        assert!(g.revoked.is_none(), "the crash came before the grant step");
    }

    // Too young: the job leaves it.
    assert_eq!(resume_pending(&env.deps).await.expect("resume"), 0);
    assert_eq!(intents(&env).await.len(), 1);

    env.clock.advance(Duration::seconds(11));
    assert_eq!(resume_pending(&env.deps).await.expect("resume"), 1);
    for id in grants {
        let g = env.deps.private.grants().get(id).await.unwrap().unwrap();
        assert_eq!(
            g.revoked.map(|(_, why)| why),
            Some(RevokeReason::KeyRevoked),
            "the resume job ends the grants of a revoked key"
        );
    }
    assert!(intents(&env).await.is_empty());
}

/// R-2: while `revoke:<fp>` is held elsewhere, an old intent row of a key not (yet) revoked is
/// left alone; once the lock is free the row is judged (no commit happened) and dropped.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn resume_skips_row_while_revoke_lock_held() {
    let env = Env::new().await;
    let who = signed_up(&env, "lock-alice").await;
    let key = who.key_fingerprint;
    env.deps
        .private
        .pending_key_revocations()
        .insert(&key, &who.user_id, env.deps.clock.now())
        .await
        .expect("intent");
    env.clock.advance(Duration::seconds(11));

    let held = env
        .deps
        .private
        .try_advisory_lock(&format!("revoke:{key}"))
        .await
        .expect("lock")
        .expect("free");
    assert_eq!(resume_pending(&env.deps).await.expect("resume"), 0);
    assert_eq!(intents(&env).await, vec![(key, who.user_id.clone())]);
    assert_eq!(key_status(&env, &who.user_id, &key), KeyStatus::Active);

    held.release().await.expect("release");
    assert_eq!(resume_pending(&env.deps).await.expect("resume"), 1);
    assert!(intents(&env).await.is_empty());
    assert_eq!(key_status(&env, &who.user_id, &key), KeyStatus::Active);
}

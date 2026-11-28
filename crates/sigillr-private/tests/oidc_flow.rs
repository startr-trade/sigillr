//! The OIDC flow tables (FEAT-019, migration `0104_oidc_flow.sql`) against PostgreSQL.
//! Every test here needs PostgreSQL (`make test-pg`).

use secrecy::SecretString;
use sigillr_model::{Fingerprint, UserId};
use sigillr_private::{
    AuthTxn, NewAccessToken, NewCode, NewGrant, PrivateConfig, PrivateStore, ReplayKind,
    RevokeReason,
};
use sigillr_testkit::fixtures::user_id;
use sigillr_testkit::keys::{Alg, random_spki};
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};

fn now() -> OffsetDateTime {
    let t = OffsetDateTime::now_utc();
    t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
        .expect("a valid nanosecond")
}

async fn store(db: &TestDb) -> PrivateStore {
    let s = PrivateStore::connect(PrivateConfig::new(SecretString::from(db.url().to_owned())))
        .await
        .expect("connect");
    s.migrate().await.expect("migrate");
    s
}

fn key() -> Fingerprint {
    Fingerprint::of_spki(&random_spki(Alg::P256))
}

fn code(hash: u8, user: &UserId, fp: &Fingerprint, t: OffsetDateTime) -> NewCode {
    NewCode {
        code_hash: [hash; 32],
        client_id: "rp".into(),
        redirect_uri: "https://rp.example/cb".into(),
        user_id: user.clone(),
        scopes: vec!["openid".into()],
        nonce: Some("n".into()),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        auth_time: t,
        amr: vec!["mtls".into()],
        acr: "urn:sigillr:acr:self-asserted".into(),
        dpop_jkt: None,
        resource: None,
        login_key: *fp,
        login_cert_not_after: t + Duration::days(365),
        created_at: t,
        expires_at: t + Duration::seconds(60),
    }
}

fn grant_for(c: &NewCode, t: OffsetDateTime) -> NewGrant {
    NewGrant {
        user_id: c.user_id.clone(),
        client_id: c.client_id.clone(),
        scopes: c.scopes.clone(),
        login_key: c.login_key,
        expires_at: t + Duration::days(30),
    }
}

fn access(jti: &str, t: OffsetDateTime) -> NewAccessToken {
    NewAccessToken {
        jti: jti.into(),
        client_id: "rp".into(),
        kid: "k1".into(),
        issued_at: t,
        expires_at: t + Duration::minutes(10),
    }
}

/// R-2 at the store: a second redemption of a code sees it used, and refusing it revokes the
/// grant the first exchange created, as `token_reuse`.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn code_reuse_refused() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (user, fp) = (user_id(1), key());
    let c = code(1, &user, &fp, t);
    s.codes().insert(&c).await.expect("insert");

    let first = s
        .codes()
        .begin_redeem(&c.code_hash)
        .await
        .expect("redeem")
        .expect("stored");
    assert!(first.row().used_at.is_none());
    let grant = first
        .complete(grant_for(&c, t), &access("jti-1", t), t)
        .await
        .expect("complete");
    let row = s
        .access_tokens()
        .get("jti-1")
        .await
        .expect("get")
        .expect("row");
    assert_eq!(row.grant_id, grant.id);
    assert!(!row.grant_revoked);

    let second = s
        .codes()
        .begin_redeem(&c.code_hash)
        .await
        .expect("redeem")
        .expect("stored");
    assert!(second.row().used_at.is_some());
    assert_eq!(second.row().grant_id, Some(grant.id));
    let ended = second
        .refuse_reuse(t)
        .await
        .expect("refuse")
        .expect("ended");
    assert_eq!(ended.id, grant.id);
    let g = s.grants().get(grant.id).await.expect("get").expect("grant");
    assert_eq!(g.revoked.map(|(_, r)| r), Some(RevokeReason::TokenReuse));
    assert!(
        s.access_tokens()
            .get("jti-1")
            .await
            .expect("get")
            .unwrap()
            .grant_revoked
    );
}

/// An abandoned redemption consumes nothing; an unknown code is `None`; `delete_user` takes the
/// codes and transactions.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn abandoned_redemption_keeps_the_code() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (user, fp) = (user_id(1), key());
    let c = code(2, &user, &fp, t);
    s.codes().insert(&c).await.expect("insert");
    assert!(
        s.codes()
            .begin_redeem(&[9; 32])
            .await
            .expect("redeem")
            .is_none()
    );
    let r = s.codes().begin_redeem(&c.code_hash).await.unwrap().unwrap();
    r.abandon().await.expect("abandon");
    let r = s.codes().begin_redeem(&c.code_hash).await.unwrap().unwrap();
    assert!(r.row().used_at.is_none());
    drop(r);
    assert_eq!(s.codes().count_for_user(&user).await.unwrap(), 1);

    s.auth_txns()
        .insert(&AuthTxn {
            id: "txn-1".into(),
            key_fingerprint: fp,
            user_id: user.clone(),
            request: serde_json::json!({"client_id": "rp"}),
            needs_otp: false,
            created_at: t,
            expires_at: t + Duration::minutes(10),
            used_at: None,
        })
        .await
        .expect("txn");
    assert_eq!(s.delete_user(&user).await.expect("delete"), 2);
    assert_eq!(s.codes().count_for_user(&user).await.unwrap(), 0);
}

/// A transaction is taken once, by its own certificate, before it expires.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn auth_txn_taken_once_by_its_certificate() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (user, fp) = (user_id(1), key());
    let txn = AuthTxn {
        id: "txn-1".into(),
        key_fingerprint: fp,
        user_id: user.clone(),
        request: serde_json::json!({"client_id": "rp"}),
        needs_otp: false,
        created_at: t,
        expires_at: t + Duration::minutes(10),
        used_at: None,
    };
    s.auth_txns().insert(&txn).await.expect("insert");
    assert!(
        s.auth_txns()
            .take("txn-1", &key(), t)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.auth_txns()
            .take("txn-1", &fp, t + Duration::minutes(11))
            .await
            .unwrap()
            .is_none()
    );
    let got = s
        .auth_txns()
        .take("txn-1", &fp, t)
        .await
        .unwrap()
        .expect("taken");
    assert_eq!(got.request, txn.request);
    assert!(s.auth_txns().take("txn-1", &fp, t).await.unwrap().is_none());
}

/// A proof id is accepted once until it expires; `oidc_gc` deletes what has expired.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn replay_caught_and_gc_deletes_expired() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let exp = t + Duration::seconds(65);
    let r = s.replay();
    assert!(
        r.first_use(ReplayKind::Dpop, "jkt", "j1", exp, t)
            .await
            .unwrap()
    );
    assert!(
        !r.first_use(ReplayKind::Dpop, "jkt", "j1", exp, t)
            .await
            .unwrap()
    );
    assert!(
        r.first_use(ReplayKind::Assertion, "jkt", "j1", exp, t)
            .await
            .unwrap()
    );
    assert!(
        r.first_use(ReplayKind::Dpop, "other", "j1", exp, t)
            .await
            .unwrap()
    );
    // Expired: accepted again.
    let later = t + Duration::seconds(70);
    assert!(
        r.first_use(
            ReplayKind::Dpop,
            "jkt",
            "j1",
            later + Duration::seconds(65),
            later
        )
        .await
        .unwrap()
    );

    let (user, fp) = (user_id(1), key());
    s.codes().insert(&code(3, &user, &fp, t)).await.unwrap();
    assert_eq!(s.oidc_gc(t).await.unwrap(), 0);
    let n = s.oidc_gc(t + Duration::minutes(5)).await.unwrap();
    // The code and the three replay entries (the renewed one expired at +135 s).
    assert_eq!(n, 4);
    assert_eq!(s.oidc_gc(t + Duration::minutes(5)).await.unwrap(), 0);
}

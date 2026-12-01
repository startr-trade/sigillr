//! The OIDC flow tables (FEAT-019, migration `0104_oidc_flow.sql`) against PostgreSQL.
//! Every test here needs PostgreSQL (`make test-pg`).

use secrecy::SecretString;
use sigillr_model::{Fingerprint, UserId};
use sigillr_private::{
    AuthTxn, NewAccessToken, NewCode, NewGrant, PrivateConfig, PrivateStore, PushedRequest,
    ReplayKind, RevokeReason,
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
    let s = PrivateStore::connect(PrivateConfig::new(
        SecretString::from(db.url().to_owned()),
        db.tls(),
    ))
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
        resource: None,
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

/// A redemption dropped unfinished (MNT-004) ends its session: the row lock is gone, the code is
/// still redeemable, and no connection inside a transaction goes back to the pool.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn dropped_redemption_leaves_the_code_and_no_open_transaction() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (user, fp) = (user_id(1), key());
    let c = code(3, &user, &fp, t);
    s.codes().insert(&c).await.expect("insert");
    let r = s.codes().begin_redeem(&c.code_hash).await.unwrap().unwrap();
    drop(r);

    let watcher = db.client().await;
    let open_tx = || async {
        let n: i64 = watcher
            .query_one(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND state LIKE 'idle in transaction%' AND pid <> pg_backend_pid()",
                &[],
            )
            .await
            .expect("pg_stat_activity")
            .get(0);
        n
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while open_tx().await > 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the dropped redemption's session still holds a transaction"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    // Every pooled connection is outside a transaction, and the code is redeemable at once.
    for _ in 0..8 {
        assert_eq!(s.codes().count_for_user(&user).await.unwrap(), 1);
    }
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        s.codes().begin_redeem(&c.code_hash),
    )
    .await
    .expect("the row lock was released")
    .unwrap()
    .unwrap();
    assert!(r.row().used_at.is_none(), "nothing was consumed");
    r.complete(grant_for(&c, t), &access("jti-dropped", t), t)
        .await
        .expect("complete");
    assert_eq!(open_tx().await, 0);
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

fn pushed(hash: u8, client: &str, t: OffsetDateTime) -> PushedRequest {
    PushedRequest {
        ref_hash: [hash; 32],
        client_id: client.into(),
        params: serde_json::json!({"client_id": client, "scope": "openid"}),
        created_at: t,
        expires_at: t + Duration::seconds(60),
        used_at: None,
    }
}

/// FTR-009 R-1, R-2 at the store: a pushed request is taken once, only by the client that pushed
/// it and only before it expires; another client's attempt does not consume it.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pushed_request_take_is_single_use_and_client_bound() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let p = s.pushed_requests();
    let a = pushed(1, "client-a", t);
    p.insert(&a).await.expect("insert");
    assert!(
        matches!(
            p.insert(&a).await,
            Err(sigillr_private::PrivateError::Conflict(_))
        ),
        "a duplicate hash is a conflict"
    );
    assert_eq!(p.pending_for_client("client-a", t).await.expect("count"), 1);
    assert_eq!(p.pending_for_client("client-b", t).await.expect("count"), 0);

    assert!(
        p.take(&a.ref_hash, "client-b", t)
            .await
            .expect("take")
            .is_none(),
        "another client's reference is refused"
    );
    assert!(
        p.take(&[9; 32], "client-a", t)
            .await
            .expect("take")
            .is_none()
    );
    let got = p
        .take(&a.ref_hash, "client-a", t + Duration::seconds(1))
        .await
        .expect("take")
        .expect("the owner takes it, after client-b's attempt");
    assert_eq!(got.client_id, "client-a");
    assert_eq!(got.params, a.params);
    assert_eq!(got.used_at, Some(t + Duration::seconds(1)));
    assert!(
        p.take(&a.ref_hash, "client-a", t + Duration::seconds(2))
            .await
            .expect("take")
            .is_none(),
        "single use"
    );
    assert_eq!(p.pending_for_client("client-a", t).await.expect("count"), 0);

    let late = pushed(2, "client-a", t);
    p.insert(&late).await.expect("insert");
    assert!(
        p.take(&late.ref_hash, "client-a", t + Duration::seconds(60))
            .await
            .expect("take")
            .is_none(),
        "expired at expires_at"
    );
    assert!(
        p.take(&late.ref_hash, "client-a", t + Duration::seconds(59))
            .await
            .expect("take")
            .is_some(),
        "still good just before"
    );
}

/// FTR-009 R-3 at the store: `revoke_for_client` ends the person's grant at that client, as
/// `rp_logout`, and leaves their grant at another client live.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revoke_for_client_ends_only_that_client() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let user = user_id(7);
    let fp = key();
    let new = |client: &str| NewGrant {
        user_id: user.clone(),
        client_id: client.into(),
        scopes: vec!["openid".into()],
        login_key: fp,
        expires_at: t + Duration::days(30),
        resource: None,
    };
    let a = s.grants().create(new("client-a"), t).await.expect("a");
    let b = s.grants().create(new("client-b"), t).await.expect("b");
    s.refresh_tokens().issue(a.id, t).await.expect("issue a");

    let later = t + Duration::seconds(5);
    let ended = s
        .grants()
        .revoke_for_client(&user, "client-a", RevokeReason::RpLogout, later)
        .await
        .expect("revoke");
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].id, a.id);
    let a = s.grants().get(a.id).await.expect("get").expect("a row");
    assert_eq!(a.revoked, Some((later, RevokeReason::RpLogout)));
    assert!(
        s.grants()
            .get(b.id)
            .await
            .expect("get")
            .expect("b")
            .is_live(later)
    );

    let again = s
        .grants()
        .revoke_for_client(&user, "client-a", RevokeReason::RpLogout, later)
        .await
        .expect("again");
    assert!(again.is_empty(), "nothing left to end is not an error");
    assert_eq!(
        RevokeReason::parse("rp_logout"),
        Some(RevokeReason::RpLogout)
    );
}

/// FTR-009: `oidc_gc` deletes expired pushed requests, used or not, and keeps live ones.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn oidc_gc_deletes_expired_pushed_requests() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let p = s.pushed_requests();
    let used = pushed(1, "rp", t);
    let unused = pushed(2, "rp", t);
    let live = pushed(3, "rp", t + Duration::seconds(120));
    for r in [&used, &unused, &live] {
        p.insert(r).await.expect("insert");
    }
    p.take(&used.ref_hash, "rp", t)
        .await
        .expect("take")
        .expect("used");
    s.oidc_gc(t + Duration::seconds(61)).await.expect("gc");
    assert_eq!(
        p.pending_for_client("rp", t + Duration::seconds(61))
            .await
            .expect("count"),
        1,
        "only the live row is left"
    );
    assert!(
        p.take(&live.ref_hash, "rp", t + Duration::seconds(61))
            .await
            .expect("take")
            .is_some()
    );
    assert!(
        p.take(&unused.ref_hash, "rp", t)
            .await
            .expect("take")
            .is_none(),
        "deleted"
    );
}

//! The lock order of a refresh token's rotation against a revoke (DEF-034 R-2).
//! Every test here needs PostgreSQL (`make test-pg`).

use secrecy::SecretString;
use sigillr_model::Fingerprint;
use sigillr_private::{NewGrant, PrivateConfig, PrivateStore, RefreshPolicy, RotateOutcome};
use sigillr_testkit::fixtures::user_id;
use sigillr_testkit::keys::{Alg, random_spki};
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};

const POLICY: RefreshPolicy = RefreshPolicy {
    idle: Duration::days(7),
};

/// Now, truncated to the microsecond PostgreSQL stores.
fn now() -> OffsetDateTime {
    let t = OffsetDateTime::now_utc();
    t.replace_nanosecond(t.nanosecond() / 1000 * 1000)
        .expect("a valid nanosecond")
}

/// A connected and migrated store on the test database.
async fn store(db: &TestDb) -> PrivateStore {
    let config = PrivateConfig::new(SecretString::from(db.url().to_owned()), db.tls());
    let s = PrivateStore::connect(config).await.expect("connect");
    s.migrate().await.expect("migrate");
    s
}

/// A raw connection to the test database, on the private schema.
async fn raw(db: &TestDb) -> tokio_postgres::Client {
    let conn = db.client().await;
    conn.batch_execute("SET search_path = sigillr_private, pg_catalog")
        .await
        .expect("search_path");
    conn
}

/// R-2: a rotation that starts while a revoke holds the grant's row waits for the grant first,
/// holding nothing the revoke needs; the revoke deletes the token and commits, and the rotation
/// then finds no token. Before the fix the rotation locked the token row first, the revoke's
/// DELETE waited on it, and PostgreSQL aborted one of the two with `deadlock detected`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn rotate_waiting_on_a_revoke_does_not_deadlock() {
    let db = TestDb::new();
    let store = store(&db).await;
    let t = now();
    let grant = store
        .grants()
        .create(
            NewGrant {
                user_id: user_id(1),
                client_id: format!("client-{}", uuid::Uuid::new_v4()),
                scopes: vec!["openid".to_owned()],
                login_key: Fingerprint::of_spki(&random_spki(Alg::P256)),
                expires_at: t + Duration::days(30),
                resource: None,
            },
            t,
        )
        .await
        .expect("create");
    let token = store
        .refresh_tokens()
        .issue(grant.id, t)
        .await
        .expect("issue");
    let gid = grant.id.as_uuid();

    // The revoke's first step: lock the grant's row.
    let mut revoker = raw(&db).await;
    let tx = revoker.transaction().await.expect("begin");
    tx.execute("SELECT 1 FROM grants WHERE id = $1 FOR UPDATE", &[&gid])
        .await
        .expect("lock the grant");

    let rotating = {
        let store = store.clone();
        let presented = token.expose().to_owned();
        let at = t + Duration::minutes(1);
        tokio::spawn(async move { store.refresh_tokens().rotate(&presented, &POLICY, at).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !rotating.is_finished(),
        "the rotation waits for the revoke's lock on the grant"
    );

    // The revoke's next steps, as `end_grants` runs them, then its commit.
    let updated = tx
        .execute(
            "UPDATE grants SET revoked_at = $2, revoked_reason = 'user' WHERE id = $1",
            &[&gid, &(t + Duration::minutes(1))],
        )
        .await;
    let deleted = tx
        .execute("DELETE FROM refresh_tokens WHERE grant_id = $1", &[&gid])
        .await;
    let committed = tx.commit().await;
    let rotated = rotating.await.expect("the rotation task");

    assert!(updated.is_ok(), "the revoke's UPDATE: {updated:?}");
    assert!(deleted.is_ok(), "the revoke's DELETE: {deleted:?}");
    assert!(committed.is_ok(), "the revoke's commit: {committed:?}");
    assert!(
        matches!(rotated, Ok(RotateOutcome::Unknown)),
        "the rotation finds the token gone: {rotated:?}"
    );
}

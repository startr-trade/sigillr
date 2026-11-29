//! The passkey tables against PostgreSQL (FTR-010 T4): migration safety, the single-use
//! challenge, purge, deletion at disable, and the TOTP anchor (`ON DELETE RESTRICT`) that
//! renewal never trips. Every test here needs PostgreSQL (`make test-pg`).

use secrecy::SecretString;
use sigillr_model::UserId;
use sigillr_private::{
    ChallengePurpose, ChallengeRow, NewOutboxRow, PasskeyRow, PrivateConfig, PrivateStore,
    SealedSecret,
};
use sigillr_testkit::fixtures::user_id;
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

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

async fn raw(db: &TestDb) -> sqlx::PgConnection {
    let mut conn = <sqlx::PgConnection as sqlx::Connection>::connect(db.url())
        .await
        .expect("connect");
    sqlx::raw_sql("SET search_path = sigillr_private, pg_catalog")
        .execute(&mut conn)
        .await
        .expect("search_path");
    conn
}

fn sealed(tag: &str) -> SealedSecret {
    SealedSecret {
        ct: format!("vault:v1:{tag}").into_bytes(),
        key_id: "transit-v1:transit/sigillr-totp".to_owned(),
    }
}

fn codes() -> Vec<(i16, String)> {
    (0..10)
        .map(|i| (i, format!("$argon2id$v=19$m=19456,t=2,p=1$fake{i}")))
        .collect()
}

/// An identity with a live TOTP factor.
async fn with_totp(s: &PrivateStore, u: &UserId, t: OffsetDateTime) {
    assert!(
        s.second_factor()
            .confirm(u, &sealed("totp"), 1, &codes(), t)
            .await
            .expect("confirm")
    );
}

fn passkey(u: &UserId, cred: &[u8], t: OffsetDateTime) -> PasskeyRow {
    PasskeyRow {
        id: Uuid::new_v4(),
        user_id: u.clone(),
        credential_id: cred.to_vec(),
        public_key_ct: b"vault:v1:sealed-key".to_vec(),
        public_key_scheme: "transit-v1:transit/sigillr-totp".to_owned(),
        sign_count: 0,
        created_at: t,
    }
}

fn challenge(
    byte: u8,
    purpose: ChallengePurpose,
    u: Option<&UserId>,
    exp: OffsetDateTime,
) -> ChallengeRow {
    ChallengeRow {
        challenge_sha256: [byte; 32],
        purpose,
        session: "session-a".to_owned(),
        user_id: u.cloned(),
        expires_at: exp,
    }
}

async fn rows(conn: &mut sqlx::PgConnection, table: &str, u: &UserId) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} WHERE user_id = $1"
    )))
    .bind(u.as_str())
    .fetch_one(conn)
    .await
    .expect("count")
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn passkey_tables_migrate_twice() {
    let db = TestDb::new();
    let s = store(&db).await;
    s.migrate().await.expect("migrate again");
    let sql = include_str!("../migrations/0910_passkeys.sql");
    let mut conn = raw(&db).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut conn)
        .await
        .expect("0910 runs twice");
    s.check_migrated().await.expect("still migrated");
    let n: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'sigillr_private' \
         AND table_name IN ('passkeys', 'passkey_user_handles', 'passkey_challenges')",
    )
    .fetch_one(&mut conn)
    .await
    .unwrap();
    assert_eq!(n, 3);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn purge_removes_expired_challenges() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let u = user_id(1);
    let pk = s.passkeys();
    pk.put_challenge(&challenge(
        1,
        ChallengePurpose::Recover,
        None,
        t - Duration::seconds(1),
    ))
    .await
    .unwrap();
    pk.put_challenge(&challenge(
        2,
        ChallengePurpose::Register,
        Some(&u),
        t + Duration::minutes(5),
    ))
    .await
    .unwrap();
    assert_eq!(s.purge(t).await.unwrap(), 1);
    let mut conn = raw(&db).await;
    let left: Vec<Vec<u8>> = sqlx::query_scalar("SELECT challenge_sha256 FROM passkey_challenges")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert_eq!(left, vec![vec![2u8; 32]]);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn delete_user_removes_passkeys() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let (u, other) = (user_id(1), user_id(2));
    for who in [&u, &other] {
        with_totp(&s, who, t).await;
        s.passkeys()
            .ensure_handle(who, &[who.as_str().len() as u8; 32], t)
            .await
            .unwrap();
    }
    let pk = s.passkeys();
    assert!(pk.insert(&passkey(&u, b"cred-1", t)).await.unwrap());
    assert!(pk.insert(&passkey(&u, b"cred-2", t)).await.unwrap());
    assert!(pk.insert(&passkey(&other, b"cred-3", t)).await.unwrap());
    pk.put_challenge(&challenge(
        9,
        ChallengePurpose::Register,
        Some(&u),
        t + Duration::minutes(5),
    ))
    .await
    .unwrap();
    s.delete_user(&u)
        .await
        .expect("delete_user orders passkeys before second_factor");
    let mut conn = raw(&db).await;
    for table in [
        "passkeys",
        "passkey_user_handles",
        "passkey_challenges",
        "second_factor",
    ] {
        assert_eq!(rows(&mut conn, table, &u).await, 0, "{table}");
    }
    assert_eq!(rows(&mut conn, "passkeys", &other).await, 1);
    assert_eq!(rows(&mut conn, "passkey_user_handles", &other).await, 1);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn totp_row_delete_refused_while_passkeys_exist() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let u = user_id(1);
    // No TOTP: neither a handle nor a passkey can be stored.
    assert!(s.passkeys().ensure_handle(&u, &[1; 32], t).await.is_err());
    assert!(
        s.passkeys()
            .insert(&passkey(&u, b"cred-1", t))
            .await
            .is_err()
    );
    with_totp(&s, &u, t).await;
    let handle = s.passkeys().ensure_handle(&u, &[1; 32], t).await.unwrap();
    assert_eq!(handle, vec![1; 32]);
    assert_eq!(
        s.passkeys().ensure_handle(&u, &[2; 32], t).await.unwrap(),
        vec![1; 32],
        "insert-or-get keeps the first handle"
    );
    assert!(
        s.passkeys()
            .insert(&passkey(&u, b"cred-1", t))
            .await
            .unwrap()
    );
    let mut conn = raw(&db).await;
    let refused = sqlx::query("DELETE FROM second_factor WHERE user_id = $1")
        .bind(u.as_str())
        .execute(&mut conn)
        .await;
    assert!(
        refused.is_err(),
        "the foreign key refuses the TOTP row's delete"
    );
    assert_eq!(rows(&mut conn, "second_factor", &u).await, 1);
    // Removed passkey by passkey, the restriction lifts (the handle still anchors it).
    let id: Uuid = sqlx::query_scalar("SELECT id FROM passkeys WHERE user_id = $1")
        .bind(u.as_str())
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert!(s.passkeys().remove(&u, id).await.unwrap());
    assert!(!s.passkeys().remove(&u, id).await.unwrap());
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renewal_update_keeps_passkey_rows() {
    let db = TestDb::new();
    let s = store(&db).await;
    let t = now();
    let u = user_id(1);
    with_totp(&s, &u, t).await;
    s.passkeys().ensure_handle(&u, &[7; 32], t).await.unwrap();
    let row = passkey(&u, b"cred-1", t);
    assert!(s.passkeys().insert(&row).await.unwrap());
    let phc: Vec<String> = codes().into_iter().map(|(_, p)| p).collect();
    s.second_factor()
        .put_renewal(&u, &sealed("new"), &phc, t, Duration::minutes(10))
        .await
        .unwrap();
    let outbox = NewOutboxRow {
        id: Uuid::new_v4(),
        user_id: u.clone(),
        kind: "renew-2fa".to_owned(),
        payload: serde_json::json!({}),
        created_at: t,
    };
    let generation = s
        .second_factor()
        .complete_renewal(&u, 2, outbox, t)
        .await
        .unwrap();
    assert_eq!(generation, Some(2));
    let kept = s.passkeys().by_credential(&u, b"cred-1").await.unwrap();
    assert_eq!(kept.map(|r| r.id), Some(row.id));
    assert_eq!(s.passkeys().handle(&u).await.unwrap(), Some(vec![7; 32]));
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn take_challenge_is_single_use_across_connections() {
    let db = TestDb::new();
    let a = store(&db).await;
    let b = store(&db).await;
    let t = now();
    let u = user_id(1);
    a.passkeys()
        .put_challenge(&challenge(
            3,
            ChallengePurpose::Register,
            Some(&u),
            t + Duration::minutes(5),
        ))
        .await
        .unwrap();
    // Wrong purpose or session takes nothing.
    assert_eq!(
        b.passkeys()
            .take_challenge(&[3; 32], ChallengePurpose::Recover, "session-a", t)
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        b.passkeys()
            .take_challenge(&[3; 32], ChallengePurpose::Register, "session-b", t)
            .await
            .unwrap(),
        None
    );
    let (pa, pb) = (a.passkeys(), b.passkeys());
    let (x, y) = tokio::join!(
        pa.take_challenge(&[3; 32], ChallengePurpose::Register, "session-a", t),
        pb.take_challenge(&[3; 32], ChallengePurpose::Register, "session-a", t),
    );
    let taken: Vec<_> = [x.unwrap(), y.unwrap()].into_iter().flatten().collect();
    assert_eq!(taken, vec![Some(u.clone())], "exactly one taker");
    // An expired challenge is not takeable.
    a.passkeys()
        .put_challenge(&challenge(
            4,
            ChallengePurpose::Recover,
            None,
            t + Duration::minutes(5),
        ))
        .await
        .unwrap();
    assert_eq!(
        a.passkeys()
            .take_challenge(
                &[4; 32],
                ChallengePurpose::Recover,
                "session-a",
                t + Duration::minutes(6)
            )
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        a.passkeys()
            .take_challenge(&[4; 32], ChallengePurpose::Recover, "session-a", t)
            .await
            .unwrap(),
        Some(None)
    );
}

//! FTR-022: provisional registrations and reserved names in the private store (R-14, R-15,
//! R-17). Run with `make test-pg`.

use secrecy::SecretString;
use sigillr_model::{Fingerprint, Kind, UserId};
use sigillr_private::{NewProvisional, PrivateConfig, PrivateStore, ProvisionalError, reserve_in};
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

fn row(user: &UserId, fp: Fingerprint, t: OffsetDateTime) -> NewProvisional {
    NewProvisional {
        user_id: user.clone(),
        kind: Kind::Organisation,
        pseudonym: Some("Alice".into()),
        tags: vec!["rust".into()],
        fingerprint: fp,
        key: serde_json::json!({"algorithm": "ecdsa-p256"}),
        notice_version: 1,
        notice_sha256: "ab".into(),
        created_at: t,
        confirmable_at: t + Duration::hours(24),
        expires_at: t + Duration::days(7),
    }
}

fn fp() -> Fingerprint {
    Fingerprint::of_spki(&random_spki(Alg::P256))
}

/// The insert refuses a held user_id, a held key and a full store, and reads back as written.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_insert_limits() {
    let db = TestDb::new();
    let s = store(&db).await;
    let p = s.provisional();
    let t = now();
    let (a, b, c) = (user_id(1), user_id(2), user_id(3));
    let fa = fp();
    p.insert(&row(&a, fa, t), 2).await.expect("insert");
    let got = p.by_user_id(&a).await.expect("read").expect("held");
    assert_eq!(got.row, row(&a, fa, t));
    assert!(!got.used);
    assert_eq!(
        p.by_fingerprint(&fa)
            .await
            .expect("read")
            .expect("held")
            .row
            .user_id,
        a
    );
    assert!(matches!(
        p.insert(&row(&a, fp(), t), 2).await,
        Err(ProvisionalError::UserIdTaken)
    ));
    assert!(matches!(
        p.insert(&row(&b, fa, t), 2).await,
        Err(ProvisionalError::KeyHeld)
    ));
    p.insert(&row(&b, fp(), t), 2).await.expect("second");
    assert!(matches!(
        p.insert(&row(&c, fp(), t), 2).await,
        Err(ProvisionalError::Full)
    ));
    assert_eq!(p.held_count().await.expect("count"), 2);
    let due = p.expired(t + Duration::days(8), 10).await.expect("expired");
    assert_eq!(due, [a, b]);
    assert!(p.expired(t, 10).await.expect("expired").is_empty());
}

/// `take` deletes the row only when committed; dropped or rolled back, the row stays.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_take_committed_and_rolled_back() {
    let db = TestDb::new();
    let s = store(&db).await;
    let p = s.provisional();
    let t = now();
    let a = user_id(1);
    p.insert(&row(&a, fp(), t), 10).await.expect("insert");
    let (r, take) = p.take(&a).await.expect("take").expect("held");
    assert_eq!(r.row.user_id, a);
    drop(take);
    assert!(
        p.by_user_id(&a).await.expect("read").is_some(),
        "dropped: kept"
    );
    let (_, take) = p.take(&a).await.expect("take").expect("held");
    take.rollback().await.expect("rollback");
    assert!(
        p.by_user_id(&a).await.expect("read").is_some(),
        "rolled back: kept"
    );
    let (_, take) = p.take(&a).await.expect("take").expect("held");
    take.commit().await.expect("commit");
    assert!(
        p.by_user_id(&a).await.expect("read").is_none(),
        "committed: gone"
    );
    assert!(p.take(&a).await.expect("take").is_none());
}

/// `mark_used` writes once; the purge's transaction deletes the user and reserves the name.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn provisional_mark_used_once_and_reserve() {
    let db = TestDb::new();
    let s = store(&db).await;
    let p = s.provisional();
    let t = now();
    let a = user_id(1);
    p.insert(&row(&a, fp(), t), 10).await.expect("insert");
    assert!(p.mark_used(&a).await.expect("mark"));
    assert!(!p.mark_used(&a).await.expect("again"));
    assert!(p.by_user_id(&a).await.expect("read").expect("held").used);

    let (_, take) = p.take(&a).await.expect("take").expect("held");
    PrivateStore::delete_user_in(take.client(), &a)
        .await
        .expect("delete");
    let sha = [9u8; 32];
    reserve_in(take.client(), sha, t.date())
        .await
        .expect("reserve");
    reserve_in(take.client(), sha, t.date())
        .await
        .expect("twice");
    take.commit().await.expect("commit");
    assert!(p.is_reserved(sha).await.expect("reserved"));
    assert!(!p.is_reserved([1u8; 32]).await.expect("not reserved"));
    assert_eq!(p.reserved_count().await.expect("count"), 1);
    assert_eq!(p.held_count().await.expect("count"), 0);
}

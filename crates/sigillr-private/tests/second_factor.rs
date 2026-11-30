//! The second factor's private tables against PostgreSQL (FEAT-032 T3): the store half of R-3
//! (window and lockout) and of R-1 (confirm once), and deletion at disable. The end-to-end
//! `second_factor_attempts_rate_limited_and_locked` runs over HTTP in `crates/sigillr/tests`.
//! Every test here needs PostgreSQL (`make test-pg`).

use secrecy::SecretString;
use sigillr_private::{AttemptLimits, PrivateConfig, PrivateStore, SealedSecret};
use sigillr_testkit::fixtures::user_id;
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

const LIMITS: AttemptLimits = AttemptLimits {
    max_failures: 5,
    window: Duration::minutes(15),
    lockout: Duration::minutes(15),
};

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_store_attempts_window_and_lockout() {
    let db = TestDb::new();
    let s = store(&db).await;
    let sf = s.second_factor();
    let u = user_id(1);
    let subject = format!("user:{}", u.as_str());
    let t0 = now();

    for i in 1..=4u32 {
        let st = sf
            .record_failure(&subject, &u, LIMITS, t0 + Duration::seconds(i.into()))
            .await
            .unwrap();
        assert_eq!(st.failures, i);
        assert_eq!(st.locked_until, None);
    }
    let t5 = t0 + Duration::seconds(5);
    let st = sf.record_failure(&subject, &u, LIMITS, t5).await.unwrap();
    assert_eq!(st.failures, 5);
    assert_eq!(st.locked_until, Some(t5 + Duration::minutes(15)));
    assert_eq!(
        sf.locked_until(&subject, t5).await.unwrap(),
        Some(t5 + Duration::minutes(15))
    );
    assert_eq!(
        sf.locked_until(&subject, t5 + Duration::minutes(15) + Duration::seconds(1))
            .await
            .unwrap(),
        None
    );
    // Another subject of the same user is not locked.
    assert_eq!(
        sf.locked_until(&format!("recovery:{}", u.as_str()), t5)
            .await
            .unwrap(),
        None
    );

    // A success clears the counter.
    sf.clear_attempts(&subject).await.unwrap();
    assert_eq!(sf.locked_until(&subject, t5).await.unwrap(), None);

    // A failure 16 minutes after a first failure starts a new window.
    let t1 = t0 + Duration::hours(1);
    assert_eq!(
        sf.record_failure(&subject, &u, LIMITS, t1)
            .await
            .unwrap()
            .failures,
        1
    );
    assert_eq!(
        sf.record_failure(&subject, &u, LIMITS, t1 + Duration::minutes(1))
            .await
            .unwrap()
            .failures,
        2
    );
    assert_eq!(
        sf.record_failure(&subject, &u, LIMITS, t1 + Duration::minutes(16))
            .await
            .unwrap()
            .failures,
        1
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_store_enrols_once_and_refuses_replay() {
    let db = TestDb::new();
    let s = store(&db).await;
    let sf = s.second_factor();
    let u = user_id(1);
    let t = now();

    assert_eq!(sf.summary(&u).await.unwrap().enrolled_at, None);
    sf.upsert_enrolment(&u, &sealed("a"), t, t + Duration::minutes(10))
        .await
        .unwrap();
    sf.upsert_enrolment(&u, &sealed("b"), t, t + Duration::minutes(10))
        .await
        .unwrap();
    let p = sf.pending_enrolment(&u, t).await.unwrap().expect("pending");
    assert_eq!(
        p.secret,
        sealed("b"),
        "a new enrolment replaces the earlier one"
    );
    assert!(
        sf.pending_enrolment(&u, t + Duration::minutes(10))
            .await
            .unwrap()
            .is_none(),
        "expired"
    );

    assert!(sf.confirm(&u, &p.secret, 100, &codes(), t).await.unwrap());
    assert!(
        sf.pending_enrolment(&u, t).await.unwrap().is_none(),
        "the pending row is gone"
    );
    assert!(
        !sf.confirm(&u, &sealed("c"), 101, &codes(), t)
            .await
            .unwrap(),
        "a second confirm loses"
    );
    let live = sf.live(&u).await.unwrap().expect("live");
    assert_eq!(live.secret, sealed("b"));
    assert_eq!(live.last_step, Some(100));
    assert_eq!(live.generation, 1);
    let sum = sf.summary(&u).await.unwrap();
    assert_eq!(
        (sum.enrolled_at, sum.generation, sum.codes_left),
        (Some(t), 1, 10)
    );

    assert!(
        !sf.accept_step(&u, 100).await.unwrap(),
        "the confirm's step is not replayed"
    );
    assert!(!sf.accept_step(&u, 99).await.unwrap());
    assert!(sf.accept_step(&u, 101).await.unwrap());
    assert!(!sf.accept_step(&u, 101).await.unwrap());
    assert!(
        !sf.accept_step(&user_id(2), 5).await.unwrap(),
        "no factor, no step"
    );

    assert!(
        sf.unused_code(&u, 3)
            .await
            .unwrap()
            .unwrap()
            .ends_with("fake3")
    );
    assert!(sf.use_code(&u, 3, t).await.unwrap());
    assert!(!sf.use_code(&u, 3, t).await.unwrap(), "single use");
    assert!(sf.unused_code(&u, 3).await.unwrap().is_none());
    assert_eq!(sf.summary(&u).await.unwrap().codes_left, 9);
    assert!(sf.release_code(&u, 3).await.unwrap());
    assert_eq!(sf.summary(&u).await.unwrap().codes_left, 10);
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_rows_go_with_delete_user() {
    let db = TestDb::new();
    let s = store(&db).await;
    let sf = s.second_factor();
    let (u, other) = (user_id(1), user_id(2));
    let t = now();
    for who in [&u, &other] {
        sf.upsert_enrolment(who, &sealed("p"), t, t + Duration::minutes(10))
            .await
            .unwrap();
        assert!(sf.confirm(who, &sealed("l"), 1, &codes(), t).await.unwrap());
        sf.upsert_enrolment(who, &sealed("p2"), t, t + Duration::minutes(10))
            .await
            .unwrap();
        sf.record_failure(&format!("user:{}", who.as_str()), who, LIMITS, t)
            .await
            .unwrap();
    }
    // 1 live + 1 pending + 10 codes + 1 attempt row.
    assert_eq!(s.delete_user(&u).await.unwrap(), 13);
    let sum = sf.summary(&u).await.unwrap();
    assert_eq!((sum.enrolled_at, sum.codes_left), (None, 0));
    assert!(sf.pending_enrolment(&u, t).await.unwrap().is_none());
    assert_eq!(
        sf.summary(&other).await.unwrap().codes_left,
        10,
        "other users keep theirs"
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_expired_enrolments_are_collected() {
    let db = TestDb::new();
    let s = store(&db).await;
    let sf = s.second_factor();
    let t = now();
    sf.upsert_enrolment(&user_id(1), &sealed("a"), t, t + Duration::minutes(10))
        .await
        .unwrap();
    sf.upsert_enrolment(&user_id(2), &sealed("b"), t, t + Duration::minutes(20))
        .await
        .unwrap();
    assert_eq!(
        sf.delete_expired_enrolments(t + Duration::minutes(15))
            .await
            .unwrap(),
        1
    );
    assert!(
        sf.pending_enrolment(&user_id(2), t)
            .await
            .unwrap()
            .is_some()
    );
}

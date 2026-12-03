//! Organisation invitations and invite codes against PostgreSQL (FEAT-046 T2): an invitation is
//! taken once and only by the person it names; a code is issued at most N times in the window
//! and spent once, also under two concurrent takes. Every test here needs PostgreSQL
//! (`make test-pg`).

use secrecy::SecretString;
use sigillr_private::{IssueError, PrivateConfig, PrivateStore, TakeError};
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
    let s = PrivateStore::connect(PrivateConfig::new(
        SecretString::from(db.url().to_owned()),
        db.tls(),
    ))
    .await
    .expect("connect");
    s.migrate().await.expect("migrate");
    s
}

fn hash(n: u8) -> [u8; 32] {
    [n; 32]
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn org_invites_take_is_single_use_and_member_bound() {
    let db = TestDb::new();
    let s = store(&db).await;
    let inv = s.org_invites();
    let (org, alice, bob) = (user_id(1), user_id(2), user_id(3));
    let t0 = now();
    let exp = t0 + Duration::days(14);

    let first = inv.create(&org, &alice, exp).await.expect("create");
    assert_eq!((&first.org, &first.user_id), (&org, &alice));
    // A second invitation of the same person answers the pending one.
    let again = inv
        .create(&org, &alice, exp + Duration::days(1))
        .await
        .expect("create again");
    assert_eq!(again, first);
    assert_eq!(
        inv.pending_for(&alice, t0).await.expect("pending"),
        vec![first.clone()]
    );
    assert_eq!(
        inv.sent_by(&org, t0).await.expect("sent"),
        vec![first.clone()]
    );

    // Another person cannot take it, and the row stays.
    assert!(matches!(
        inv.take(first.id, &bob, t0).await,
        Err(TakeError::WrongMember)
    ));
    assert!(matches!(
        inv.take(Uuid::new_v4(), &alice, t0).await,
        Err(TakeError::NotFound)
    ));
    // Past its life it is refused.
    assert!(matches!(
        inv.take(first.id, &alice, exp).await,
        Err(TakeError::Expired)
    ));
    // The named person takes it once.
    let taken = inv.take(first.id, &alice, t0).await.expect("take");
    assert_eq!(taken, first);
    assert!(matches!(
        inv.take(first.id, &alice, t0).await,
        Err(TakeError::NotFound)
    ));
    assert!(
        inv.pending_for(&alice, t0)
            .await
            .expect("pending")
            .is_empty()
    );

    // Restore puts it back with its id; twice is harmless.
    inv.restore(&taken).await.expect("restore");
    inv.restore(&taken).await.expect("restore twice");
    assert_eq!(
        inv.pending_for(&alice, t0).await.expect("pending"),
        vec![first.clone()]
    );

    // Purging at expiry removes it.
    let other = inv
        .create(&org, &bob, t0 + Duration::days(1))
        .await
        .expect("create bob");
    assert_eq!(
        inv.purge_expired(t0 + Duration::days(2))
            .await
            .expect("purge"),
        1
    );
    assert!(
        inv.sent_by(&org, t0)
            .await
            .expect("sent")
            .iter()
            .all(|i| i.id != other.id)
    );
    assert_eq!(inv.purge_expired(exp).await.expect("purge"), 1);
    assert!(inv.sent_by(&org, t0).await.expect("sent").is_empty());

    // delete_user removes the invited person's rows.
    inv.create(&org, &alice, exp).await.expect("create");
    s.delete_user(&alice).await.expect("delete_user");
    assert!(
        inv.pending_for(&alice, t0)
            .await
            .expect("pending")
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn org_codes_issue_is_capped_and_take_single_use() {
    let db = TestDb::new();
    let s = store(&db).await;
    let codes = s.org_codes();
    let (issuer, org, org2) = (user_id(1), user_id(2), user_id(3));
    let window = Duration::days(30);
    let t0 = now();

    for i in 0..5u8 {
        let at = t0 + Duration::minutes(i64::from(i));
        codes
            .issue(&issuer, hash(i), at, at + Duration::days(14), 5, window)
            .await
            .expect("issue");
    }
    // The 6th code in the window is refused with the oldest code's date.
    let sixth = codes
        .issue(
            &issuer,
            hash(9),
            t0 + Duration::hours(1),
            t0 + Duration::days(14),
            5,
            window,
        )
        .await;
    match sixth {
        Err(IssueError::TooMany { oldest }) => assert_eq!(oldest, t0),
        other => panic!("expected TooMany, got {other:?}"),
    }
    // Once the oldest leaves the window, one more may be issued.
    codes
        .issue(
            &issuer,
            hash(9),
            t0 + window + Duration::seconds(30),
            t0 + window + Duration::days(14),
            5,
            window,
        )
        .await
        .expect("issue after the window");

    // Two takes at once: exactly one spends the code.
    let (a, b) = tokio::join!(
        codes.take(hash(1), &org, t0),
        codes.take(hash(1), &org2, t0)
    );
    let spent: Vec<_> = [a.expect("take a"), b.expect("take b")]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(
        spent,
        vec![issuer.clone()],
        "exactly one take spends the code"
    );
    assert_eq!(codes.take(hash(1), &org, t0).await.expect("take"), None);
    // Release lets it be taken again.
    codes.release(hash(1)).await.expect("release");
    assert_eq!(
        codes.take(hash(1), &org, t0).await.expect("take"),
        Some(issuer.clone())
    );
    // Unknown and expired codes give nothing.
    assert_eq!(codes.take(hash(77), &org, t0).await.expect("take"), None);
    assert_eq!(
        codes
            .take(hash(2), &org, t0 + Duration::days(15))
            .await
            .expect("take"),
        None
    );

    // The issuer's list shows use, newest first, never a code.
    let list = codes
        .issued_by(&issuer, t0 - Duration::days(1))
        .await
        .expect("list");
    assert_eq!(list.len(), 6);
    assert!(list.windows(2).all(|w| w[0].created_at >= w[1].created_at));
    let used = list
        .iter()
        .find(|r| r.used_by.as_ref() == Some(&org))
        .expect("used row");
    assert!(used.used_at.is_some());

    // Purge removes rows created before the cut.
    assert_eq!(
        codes.purge(t0 + Duration::minutes(2)).await.expect("purge"),
        2
    );
    assert_eq!(
        codes
            .issued_by(&issuer, t0 - Duration::days(1))
            .await
            .expect("list")
            .len(),
        4
    );
}

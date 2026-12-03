//! Organisations' domain proofs against PostgreSQL (FTR-030 T4): a pending row becomes
//! verified, the re-check claims due rows past locked ones, one domain is verified by one
//! organisation, and disabling an organisation deletes its row. Every test here needs
//! PostgreSQL (`make test-pg`).

use secrecy::SecretString;
use sigillr_private::{DomainProofState, MarkError, PrivateConfig, PrivateStore};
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

async fn ok(_: sigillr_private::DomainProofRow) -> Result<(), std::convert::Infallible> {
    Ok(())
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proofs_put_get_due() {
    let db = TestDb::new();
    let s = store(&db).await;
    let dp = s.domain_proofs();
    let (a, b, c) = (user_id(1), user_id(2), user_id(3));
    let t0 = now();
    let day = Duration::days(1);

    let p = dp
        .put_pending(&a, "a.example.org", "tok1", t0)
        .await
        .expect("pending");
    assert_eq!(p.state, DomainProofState::Pending);
    // A pending row is replaced.
    let p = dp
        .put_pending(&a, "a.example.org", "tok2", t0)
        .await
        .expect("replace");
    assert_eq!(p.token, "tok2");
    assert_eq!(dp.get(&a).await.expect("get"), Some(p));

    for (o, d) in [
        (&a, "a.example.org"),
        (&b, "b.example.org"),
        (&c, "c.example.org"),
    ] {
        if o != &a {
            dp.put_pending(o, d, "t", t0).await.expect("pending");
        }
        dp.mark_verified(o, t0, t0 + Duration::days(90), ok)
            .await
            .expect("verified");
    }
    let v = dp.get(&a).await.expect("get").expect("row");
    assert_eq!(v.state, DomainProofState::Verified);
    assert_eq!(v.expires_at, Some(t0 + Duration::days(90)));
    // A verified row is not replaced by a pending one.
    assert!(dp.put_pending(&a, "x.example.org", "t", t0).await.is_err());

    // Nothing is due inside the interval.
    assert!(
        dp.due(t0 + Duration::hours(1), day, 50)
            .await
            .expect("due")
            .is_empty()
    );
    // Past it, every row is due; a row locked by another transaction is skipped.
    let mut client = db.client().await;
    let tx = client.transaction().await.expect("tx");
    tx.execute(
        "SELECT 1 FROM sigillr_private.domain_proofs WHERE org = $1 FOR UPDATE",
        &[&b.as_str()],
    )
    .await
    .expect("lock b");
    let t1 = t0 + day;
    let due = dp.due(t1, day, 50).await.expect("due");
    let orgs: Vec<_> = due.iter().map(|r| r.org.clone()).collect();
    assert_eq!(orgs, vec![a.clone(), c.clone()]);
    tx.rollback().await.expect("rollback");
    // The claimed rows are stamped; only b is due now; the batch limit holds.
    let due = dp.due(t1, day, 50).await.expect("due");
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].org, b);
    assert_eq!(dp.due(t1 + day, day, 2).await.expect("due").len(), 2);

    // Checks: a failure starts failing_since once; a pass clears it.
    let t2 = t1 + day * 2;
    let r = dp
        .mark_checked(&a, t2, false)
        .await
        .expect("fail")
        .expect("row");
    assert_eq!(r.failing_since, Some(t2));
    let r = dp
        .mark_checked(&a, t2 + day, false)
        .await
        .expect("fail")
        .expect("row");
    assert_eq!(r.failing_since, Some(t2));
    let r = dp
        .mark_checked(&a, t2 + day * 2, true)
        .await
        .expect("pass")
        .expect("row");
    assert_eq!((r.failing_since, r.last_ok_at), (None, Some(t2 + day * 2)));
    let r = dp
        .renew(&a, t2, t2 + Duration::days(90))
        .await
        .expect("renew")
        .expect("row");
    assert_eq!(r.expires_at, Some(t2 + Duration::days(90)));

    // Pending rows older than the cut are purged; verified ones stay.
    let d = user_id(4);
    dp.put_pending(&d, "d.example.org", "t", t0)
        .await
        .expect("pending");
    assert_eq!(
        dp.purge_pending(t0 + Duration::days(7))
            .await
            .expect("purge"),
        1
    );
    assert!(dp.get(&d).await.expect("get").is_none());
    assert!(dp.delete(&c).await.expect("delete"));
    assert!(!dp.delete(&c).await.expect("delete again"));
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proofs_one_verified_per_domain() {
    let db = TestDb::new();
    let s = store(&db).await;
    let dp = s.domain_proofs();
    let (a, b) = (user_id(1), user_id(2));
    let t0 = now();
    let end = t0 + Duration::days(90);
    dp.put_pending(&a, "example.org", "ta", t0)
        .await
        .expect("a");
    // Two organisations may hold pending challenges for one domain.
    dp.put_pending(&b, "example.org", "tb", t0)
        .await
        .expect("b");
    dp.mark_verified(&a, t0, end, ok).await.expect("a verified");
    let second = dp.mark_verified(&b, t0, end, ok).await;
    assert!(matches!(second, Err(MarkError::Taken)), "{second:?}");
    // A failure inside the transaction rolls the row back.
    dp.delete(&a).await.expect("delete a");
    let failed: Result<(), MarkError<&str>> = dp
        .mark_verified(&b, t0, end, |_| async { Err("registry refused") })
        .await;
    assert!(matches!(failed, Err(MarkError::Then("registry refused"))));
    assert_eq!(
        dp.get(&b).await.expect("get").expect("row").state,
        DomainProofState::Pending
    );
    dp.mark_verified(&b, t0, end, ok)
        .await
        .expect("b verified once a is gone");
    let none = dp.mark_verified(&b, t0, end, ok).await;
    assert!(matches!(none, Err(MarkError::NoPending)));
}

/// R-7: disabling an organisation deletes its pending or verified row.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disabling_an_organisation_deletes_its_domain_proof_row() {
    let db = TestDb::new();
    let s = store(&db).await;
    let dp = s.domain_proofs();
    let (a, b) = (user_id(1), user_id(2));
    let t0 = now();
    dp.put_pending(&a, "a.example.org", "t", t0)
        .await
        .expect("a");
    dp.put_pending(&b, "b.example.org", "t", t0)
        .await
        .expect("b");
    dp.mark_verified(&b, t0, t0 + Duration::days(90), ok)
        .await
        .expect("b verified");
    assert!(s.delete_user(&a).await.expect("delete a") >= 1);
    assert!(s.delete_user(&b).await.expect("delete b") >= 1);
    assert!(dp.get(&a).await.expect("get").is_none());
    assert!(dp.get(&b).await.expect("get").is_none());
}

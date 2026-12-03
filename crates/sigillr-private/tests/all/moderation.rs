//! FEAT-048 R-2, R-3: reports, appeals and allowances in the private store.

use secrecy::SecretString;
use sigillr_model::names::{Field, fold};
use sigillr_private::{
    AppealStatus, DecisionKind, NewAppeal, NewReport, PrivateConfig, PrivateError, PrivateStore,
    ReportReason, ReportStatus,
};
use sigillr_testkit::fixtures::user_id;
use sigillr_testkit::pg::TestDb;
use time::{Date, Duration, Month};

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

fn day0() -> Date {
    Date::from_calendar_date(2026, Month::November, 1).expect("a date")
}

fn appeal(value: &str, day: Date) -> NewAppeal {
    NewAppeal {
        kind: Field::UserId,
        value: value.to_owned(),
        refusal_code: "email_spelled_out".to_owned(),
        note: Some("my real handle".to_owned()),
        token_hash: [7u8; 32],
        day,
    }
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn moderation_store_roundtrip() {
    let db = TestDb::new();
    let s = store(&db).await;
    let m = s.moderation();
    let d0 = day0();

    // A report round-trips, and counts as open.
    let target = user_id(1);
    let rid = m
        .insert_report(&NewReport {
            target: target.clone(),
            reason: ReportReason::Impersonation,
            note: Some("pretends to be someone".to_owned()),
            day: d0,
        })
        .await
        .unwrap();
    let r = m.report(rid).await.unwrap().expect("the report");
    assert_eq!(r.target, target);
    assert_eq!(r.reason, ReportReason::Impersonation);
    assert_eq!(r.status, ReportStatus::Open);
    assert_eq!(r.created_day, d0);
    assert_eq!(r.decided_day, None);
    assert_eq!(m.open_report_count().await.unwrap(), 1);
    assert_eq!(
        m.list_reports(Some(ReportStatus::Open))
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        m.list_reports(Some(ReportStatus::Upheld))
            .await
            .unwrap()
            .is_empty()
    );

    // An appeal round-trips, token hash included.
    let value = "Jane-At-Gmail-Com";
    let aid = m.insert_appeal(&appeal(value, d0)).await.unwrap();
    let a = m.appeal(aid).await.unwrap().expect("the appeal");
    assert_eq!(a.kind, Field::UserId);
    assert_eq!(a.value, value);
    assert_eq!(a.refusal_code, "email_spelled_out");
    assert_eq!(a.token_hash, [7u8; 32]);
    assert_eq!(a.status, AppealStatus::Open);
    assert_eq!(m.list_appeals(None).await.unwrap().len(), 1);
    assert!(
        m.allowance(Field::UserId, &fold(value))
            .await
            .unwrap()
            .is_none()
    );

    // Nothing decided, nothing to audit.
    assert!(m.unaudited().await.unwrap().is_empty());

    // Upholding writes the allowance with the decision.
    let d1 = d0 + Duration::days(1);
    m.decide_appeal(aid, AppealStatus::Upheld, Some("a real handle"), d1)
        .await
        .unwrap();
    let a = m.appeal(aid).await.unwrap().unwrap();
    assert_eq!(a.status, AppealStatus::Upheld);
    assert_eq!(a.decided_day, Some(d1));
    assert_eq!(a.decision_note.as_deref(), Some("a real handle"));
    assert_eq!(
        m.allowance(Field::UserId, &fold(value)).await.unwrap(),
        Some("email_spelled_out".to_owned())
    );
    // The allowance is per field.
    assert!(
        m.allowance(Field::Pseudonym, &fold(value))
            .await
            .unwrap()
            .is_none()
    );
    // A decision is final.
    assert!(matches!(
        m.decide_appeal(aid, AppealStatus::Rejected, None, d1).await,
        Err(PrivateError::Conflict(_))
    ));

    // A rejected appeal grants nothing.
    let other = m
        .insert_appeal(&appeal("other-at-gmail-com", d0))
        .await
        .unwrap();
    m.decide_appeal(other, AppealStatus::Rejected, None, d1)
        .await
        .unwrap();
    assert!(
        m.allowance(Field::UserId, &fold("other-at-gmail-com"))
            .await
            .unwrap()
            .is_none()
    );

    // The allowance is spent once.
    assert!(
        m.consume_allowance(Field::UserId, &fold(value))
            .await
            .unwrap()
    );
    assert!(
        !m.consume_allowance(Field::UserId, &fold(value))
            .await
            .unwrap()
    );

    // Decide the report; three decisions wait for their audit.
    m.decide_report(rid, ReportStatus::Dismissed, None, d1)
        .await
        .unwrap();
    assert_eq!(m.open_report_count().await.unwrap(), 0);
    let mut pending = m.unaudited().await.unwrap();
    pending.sort_by_key(|(k, id)| (matches!(k, DecisionKind::Appeal), *id));
    assert_eq!(pending.len(), 3, "{pending:?}");
    assert_eq!(pending[0], (DecisionKind::Report, rid));

    // A new open report and an unaudited decision survive any purge.
    let open = m
        .insert_report(&NewReport {
            target: user_id(2),
            reason: ReportReason::Impersonation,
            note: None,
            day: d0,
        })
        .await
        .unwrap();
    let far = d0 + Duration::days(400);
    let n = m.purge_decided(far, 90, 30, 30).await.unwrap();
    assert_eq!((n.reports, n.appeals), (0, 0));

    // Once audited, a decision is purged only after its retention.
    m.mark_audited(DecisionKind::Report, rid).await.unwrap();
    m.mark_audited(DecisionKind::Appeal, aid).await.unwrap();
    assert_eq!(
        m.unaudited().await.unwrap(),
        vec![(DecisionKind::Appeal, other)]
    );
    let n = m
        .purge_decided(d1 + Duration::days(30), 90, 30, 30)
        .await
        .unwrap();
    assert_eq!(
        (n.reports, n.appeals),
        (0, 0),
        "the retention day itself keeps them"
    );
    let n = m.purge_decided(far, 90, 30, 30).await.unwrap();
    assert_eq!((n.reports, n.appeals), (1, 1));
    assert!(m.report(rid).await.unwrap().is_none());
    assert!(m.appeal(aid).await.unwrap().is_none());
    assert!(m.report(open).await.unwrap().is_some());
    assert!(m.appeal(other).await.unwrap().is_some());

    // An allowance not used within its life is purged.
    let third = m
        .insert_appeal(&appeal("third-at-gmail-com", d0))
        .await
        .unwrap();
    m.decide_appeal(third, AppealStatus::Upheld, None, d1)
        .await
        .unwrap();
    let n = m
        .purge_decided(d1 + Duration::days(30), 90, 30, 30)
        .await
        .unwrap();
    assert_eq!(n.allowances, 0);
    let n = m
        .purge_decided(d1 + Duration::days(31), 90, 30, 30)
        .await
        .unwrap();
    assert_eq!(n.allowances, 1);
}

/// FTR-029 R-1: the count and the oldest open day come from one read; a decided report does not
/// count, however old.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn open_reports_summary_reads_count_and_oldest_day() {
    let db = TestDb::new();
    let s = store(&db).await;
    let m = s.moderation();
    let d0 = day0();

    let none = m.open_reports_summary().await.unwrap();
    assert_eq!((none.count, none.oldest_day), (0, None));

    let report = |n: usize, day: Date| NewReport {
        target: user_id(n),
        reason: ReportReason::Impersonation,
        note: None,
        day,
    };
    // A decided report on an older day than every open one.
    let old = m
        .insert_report(&report(1, d0 - Duration::days(9)))
        .await
        .unwrap();
    m.decide_report(old, ReportStatus::Dismissed, None, d0)
        .await
        .unwrap();
    // Three open on three days.
    for (n, back) in [(2usize, 3i64), (3, 5), (4, 1)] {
        m.insert_report(&report(n, d0 - Duration::days(back)))
            .await
            .unwrap();
    }
    let got = m.open_reports_summary().await.unwrap();
    assert_eq!(got.count, 3);
    assert_eq!(got.oldest_day, Some(d0 - Duration::days(5)));
}

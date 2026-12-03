//! `sigillr audit init-bucket`'s provisioning against versitygw (FTR-026 R-2, R-3). Each test
//! starts its own server; they need docker and run with `--ignored` (`make test-pg`).

mod support;

use std::sync::Arc;
use std::time::Duration;

use secrecy::SecretString;
use sigillr_audit::S3AuditSink;
use sigillr_audit::provision::{BucketAdmin, InitReport, ProvisionError, bucket_policy};
use sigillr_model::{Actor, AuditEvent, AuditSink, Subject, SystemClock, UserId};
use support::versitygw::{
    AUDITOR_KEY, BUCKET, RETENTION_DAYS, ROOT_PASSWORD, ROOT_USER, Versitygw, WRITER_KEY,
    lock_config, xml_text,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const RETENTION: Duration = Duration::from_secs(RETENTION_DAYS * 86_400);

fn ev(i: usize) -> AuditEvent {
    AuditEvent {
        kind: "authorisation.revoked",
        at: OffsetDateTime::now_utc(),
        actor: Actor::User(UserId::from_registry("alice").unwrap()),
        subjects: vec![Subject::Client(format!("client{i}"))],
        correlation_id: Some(format!("c{i}")),
    }
}

fn admin(m: &Versitygw) -> BucketAdmin {
    BucketAdmin::new(
        m.endpoint.clone(),
        BUCKET,
        "us-east-1",
        ROOT_USER,
        &SecretString::from(ROOT_PASSWORD),
    )
    .unwrap()
}

/// Uploads `n` events through the sink and waits until they are confirmed.
async fn drain(m: &Versitygw, n: usize) -> (S3AuditSink, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let sink = S3AuditSink::start(m.config(dir.path()), Arc::new(SystemClock)).unwrap();
    for i in 0..n {
        sink.emit(ev(i));
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let h = sink.health();
        if h.spooled_bytes == 0 && h.last_upload_ok_at.is_some() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the spool did not drain"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The spool's folder must outlive the sink.
    (sink, dir)
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.replace_nanosecond(0).unwrap().format(&Rfc3339).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn init_bucket_makes_locked_bucket_with_policy() {
    let m = Versitygw::start_bare().await;
    let report = admin(&m)
        .init(RETENTION, WRITER_KEY, AUDITOR_KEY)
        .await
        .unwrap();
    assert_eq!(
        report,
        InitReport {
            created: true,
            default_days: RETENTION_DAYS as u32,
            retention_set: true
        }
    );
    let root = m.root();
    let lock = root.bucket_get("object-lock").await;
    assert!(lock.status.is_success(), "object lock: {}", lock.text());
    let xml = lock.text();
    assert_eq!(xml_text(&xml, "ObjectLockEnabled"), Some("Enabled"));
    assert_eq!(xml_text(&xml, "Mode"), Some("COMPLIANCE"));
    assert_eq!(xml_text(&xml, "Days"), Some("2557"));
    let v = root.bucket_get("versioning").await;
    assert_eq!(xml_text(&v.text(), "Status"), Some("Enabled"));
    let p = root.bucket_get("policy").await;
    assert!(p.status.is_success(), "policy: {}", p.text());
    let read: serde_json::Value = serde_json::from_slice(&p.body).unwrap();
    let wrote: serde_json::Value =
        serde_json::from_str(&bucket_policy(BUCKET, WRITER_KEY, AUDITOR_KEY)).unwrap();
    assert_eq!(read, wrote);

    let again = admin(&m)
        .init(RETENTION, WRITER_KEY, AUDITOR_KEY)
        .await
        .unwrap();
    assert!(!again.created);
    assert!(!again.retention_set);
    assert_eq!(again.default_days, RETENTION_DAYS as u32);

    let _sink = drain(&m, 3).await;
    let keys = m.auditor().list("events/").await;
    assert!(!keys.is_empty());
    let r = m.writer().get_retention(&keys[0]).await;
    assert!(
        r.status.is_success(),
        "retention: {} {}",
        r.status,
        r.text()
    );
    assert_eq!(xml_text(&r.text(), "Mode"), Some("COMPLIANCE"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn init_bucket_never_shortens_default_retention() {
    let m = Versitygw::start_bare().await;
    let root = m.root();
    let r = root
        .bucket_put(None, &[("x-amz-bucket-object-lock-enabled", "true")], "")
        .await;
    assert!(r.status.is_success(), "create: {} {}", r.status, r.text());
    let r = root.put_lock_config(&lock_config(3000)).await;
    assert!(r.status.is_success(), "3000 days: {}", r.text());

    let report = admin(&m)
        .init(RETENTION, WRITER_KEY, AUDITOR_KEY)
        .await
        .unwrap();
    assert_eq!(
        report,
        InitReport {
            created: false,
            default_days: 3000,
            retention_set: false
        }
    );
    let xml = root.bucket_get("object-lock").await.text();
    assert_eq!(xml_text(&xml, "Days"), Some("3000"));

    let r = root.put_lock_config(&lock_config(100)).await;
    assert!(r.status.is_success(), "100 days: {}", r.text());
    let report = admin(&m)
        .init(RETENTION, WRITER_KEY, AUDITOR_KEY)
        .await
        .unwrap();
    assert_eq!(
        report,
        InitReport {
            created: false,
            default_days: RETENTION_DAYS as u32,
            retention_set: true
        }
    );
    let xml = root.bucket_get("object-lock").await.text();
    assert_eq!(xml_text(&xml, "Mode"), Some("COMPLIANCE"));
    assert_eq!(xml_text(&xml, "Days"), Some("2557"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn init_bucket_refuses_bucket_without_lock() {
    let m = Versitygw::start_bare().await;
    let root = m.root();
    let r = root.bucket_put(None, &[], "").await;
    assert!(r.status.is_success(), "create: {} {}", r.status, r.text());
    let lock_before = root.bucket_get("object-lock").await;
    let policy_before = root.bucket_get("policy").await;

    let err = admin(&m)
        .init(RETENTION, WRITER_KEY, AUDITOR_KEY)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ProvisionError::NoObjectLock),
        "wanted NoObjectLock, got {err}"
    );

    let lock_after = root.bucket_get("object-lock").await;
    assert_eq!(lock_after.status, lock_before.status);
    assert_ne!(
        xml_text(&lock_after.text(), "ObjectLockEnabled"),
        Some("Enabled")
    );
    let policy_after = root.bucket_get("policy").await;
    assert_eq!(policy_after.status, policy_before.status);
    assert!(!policy_after.status.is_success(), "no policy was written");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn store_credentials_have_only_their_rights() {
    let m = Versitygw::start_bare().await;
    admin(&m)
        .init(RETENTION, WRITER_KEY, AUDITOR_KEY)
        .await
        .unwrap();
    let _sink = drain(&m, 1).await;
    let key = m.auditor().list("events/").await.remove(0);
    let root = m.root();
    let version = root.version_id(&key).await.expect("a versioned object");
    let until = xml_text(&root.get_retention(&key).await.text(), "RetainUntilDate")
        .map(|u| OffsetDateTime::parse(u, &Rfc3339).unwrap())
        .expect("a retain-until date");
    let shorter = rfc3339(OffsetDateTime::now_utc() + time::Duration::days(1));
    let longer = rfc3339(until + time::Duration::days(1));
    let lock = lock_config(1);
    let policy = bucket_policy(BUCKET, WRITER_KEY, WRITER_KEY);

    let w = m.writer();
    let checks = [
        ("GET", w.get(&key).await),
        ("list", w.list_reply("events/").await),
        ("DELETE", w.delete(&key).await),
        (
            "DELETE of the version",
            w.delete_version(&key, &version).await,
        ),
        ("shorten", w.put_retention(&key, &shorter).await),
        (
            "change to GOVERNANCE",
            w.put_retention_mode(&key, "GOVERNANCE", &longer).await,
        ),
        ("PUT ?object-lock", w.put_lock_config(&lock).await),
        ("PUT ?policy", w.put_policy(&policy).await),
        ("PUT ?legal-hold", w.put_legal_hold(&key).await),
        (
            "PUT outside events/",
            w.put("other/x.jsonl", b"{}\n".to_vec()).await,
        ),
    ];
    for (what, r) in checks {
        assert_eq!(r.status, 403, "the writer's {what}: {}", r.text());
    }
    let r = w.put_retention(&key, &longer).await;
    assert_eq!(r.status, 200, "the writer extends: {}", r.text());

    let a = m.auditor();
    let r = a.get(&key).await;
    assert_eq!(r.status, 200, "the audit role's GET: {}", r.text());
    let r = a.list_reply("events/").await;
    assert_eq!(r.status, 200, "the audit role's list: {}", r.text());
    let r = a.put("events/x.jsonl", b"{}\n".to_vec()).await;
    assert_eq!(r.status, 403, "the audit role's PUT: {}", r.text());
    let r = a.delete_version(&key, &version).await;
    assert_eq!(
        r.status,
        403,
        "the audit role's DELETE of the version: {}",
        r.text()
    );

    let r = root.delete_version(&key, &version).await;
    assert_eq!(r.status, 403, "root's DELETE of the version: {}", r.text());
    let r = root.put_retention(&key, &shorter).await;
    assert_eq!(r.status, 403, "root shortens: {}", r.text());
}

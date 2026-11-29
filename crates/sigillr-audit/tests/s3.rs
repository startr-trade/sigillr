//! The audit sink against versitygw with object lock (R-1 to R-4). Each test starts its own server;
//! they need docker and run with `--ignored` (`make test-pg`, CI's `integration` job).

mod support;

use std::sync::Arc;
use std::time::Duration;

use sigillr_audit::{S3AuditSink, Spool, s3::object_key, verify_chain};
use sigillr_model::{Actor, AuditEvent, AuditSink, Subject, SystemClock, UserId};
use support::versitygw::{RETENTION_DAYS, Versitygw, xml_text};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

fn ev(i: usize, at: OffsetDateTime) -> AuditEvent {
    AuditEvent {
        kind: "authorisation.revoked",
        at,
        actor: Actor::User(UserId::from_registry("alice").unwrap()),
        subjects: vec![Subject::Client(format!("client{i}"))],
        correlation_id: Some(format!("c{i}")),
    }
}

/// Waits until `f` holds, for at most `limit`.
async fn until(limit: Duration, what: &str, f: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !f() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until everything spooled is uploaded and confirmed.
async fn drained(sink: &S3AuditSink, limit: Duration) {
    until(limit, "the spool to drain", || {
        let h = sink.health();
        h.spooled_bytes == 0 && h.last_upload_ok_at.is_some()
    })
    .await;
}

/// Every line of every object of `instance`, in key order, read as the audit role.
async fn stored_lines(m: &Versitygw, instance: &str) -> Vec<Vec<u8>> {
    let auditor = m.auditor();
    let keys: Vec<String> = auditor
        .list("events/")
        .await
        .into_iter()
        .filter(|k| k.contains(&format!("/{instance}/")))
        .collect();
    assert!(!keys.is_empty(), "no objects for {instance}");
    let mut lines = Vec::new();
    for k in keys {
        let r = auditor.get(&k).await;
        assert!(r.status.is_success(), "GET {k}: {} {}", r.status, r.text());
        lines.extend(r.body.split_inclusive(|&b| b == b'\n').map(<[u8]>::to_vec));
    }
    lines
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn audit_event_stored_with_object_lock() {
    let m = Versitygw::start().await;
    let dir = tempfile::tempdir().unwrap();
    let sink = S3AuditSink::start(m.config(dir.path()), Arc::new(SystemClock)).unwrap();
    let started = OffsetDateTime::now_utc();
    let events: Vec<AuditEvent> = (0..3).map(|i| ev(i, started)).collect();
    for e in &events {
        sink.emit(e.clone());
    }
    drained(&sink, Duration::from_secs(30)).await;

    let lines = stored_lines(&m, sink.instance()).await;
    assert_eq!(lines.len(), 3);
    for (line, e) in lines.iter().zip(&events) {
        // The spool's envelope (seq, instance, prev) followed by the event's own fields.
        let own = e.to_json_line();
        assert!(
            line.ends_with(&own[1..]),
            "stored line {} does not end with {}",
            String::from_utf8_lossy(line),
            String::from_utf8_lossy(&own)
        );
    }
    assert_eq!(verify_chain(lines.into_iter()).unwrap(), 3);

    let key = m.auditor().list("events/").await.remove(0);
    let r = m.writer().get_retention(&key).await;
    assert!(
        r.status.is_success(),
        "retention: {} {}",
        r.status,
        r.text()
    );
    let xml = r.text();
    assert_eq!(xml_text(&xml, "Mode"), Some("COMPLIANCE"));
    let until =
        OffsetDateTime::parse(xml_text(&xml, "RetainUntilDate").unwrap(), &Rfc3339).unwrap();
    let floor = started + time::Duration::days(RETENTION_DAYS as i64) - time::Duration::minutes(1);
    assert!(
        until >= floor,
        "retained until {until}, wanted at least {floor}"
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn events_survive_store_outage_and_restart() {
    let m = Versitygw::start().await;
    let dir = tempfile::tempdir().unwrap();
    m.pause().await;

    // The first process spools 1 000 events while the store is down, then crashes. Its batch
    // never closes, so it sends nothing that could land after the outage.
    let mut cfg = m.config(dir.path());
    cfg.batch_max_age = Duration::from_secs(3600);
    let sink = S3AuditSink::start(cfg, Arc::new(SystemClock)).unwrap();
    let instance = sink.instance().to_owned();
    let at = OffsetDateTime::now_utc();
    for i in 0..1000 {
        sink.emit(ev(i, at));
    }
    assert!(sink.health().spooled_bytes > 0);
    assert!(sink.health().accepting);
    drop(sink);

    // The next process recovers the spool and uploads it once the store is back.
    let sink = S3AuditSink::start(m.config(dir.path()), Arc::new(SystemClock)).unwrap();
    assert_eq!(sink.instance(), instance);
    tokio::time::sleep(Duration::from_secs(1)).await;
    m.unpause().await;
    drained(&sink, Duration::from_secs(120)).await;

    let lines = stored_lines(&m, &instance).await;
    assert_eq!(lines.len(), 1000);
    for (i, line) in lines.iter().enumerate() {
        let want = format!("\"correlation_id\":\"c{i}\"");
        assert!(
            String::from_utf8_lossy(line).contains(&want),
            "line {i} is out of order"
        );
    }
    assert_eq!(verify_chain(lines.into_iter()).unwrap(), 1000);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn upload_never_overwrites() {
    let m = Versitygw::start().await;
    let dir = tempfile::tempdir().unwrap();
    let instance = Spool::open(dir.path(), 1 << 30)
        .unwrap()
        .instance()
        .to_owned();
    let at = OffsetDateTime::now_utc();
    let key = object_key(at, &instance, 1);
    let foreign = b"{\"not\":\"ours\"}\n".to_vec();
    let r = m.root().put(&key, foreign.clone()).await;
    assert!(
        r.status.is_success(),
        "pre-create: {} {}",
        r.status,
        r.text()
    );

    let sink = S3AuditSink::start(m.config(dir.path()), Arc::new(SystemClock)).unwrap();
    assert_eq!(sink.instance(), instance);
    for i in 0..3 {
        sink.emit(ev(i, at));
    }
    until(Duration::from_secs(30), "the upload to halt", || {
        sink.health().upload_halted
    })
    .await;

    assert!(sink.health().spooled_bytes > 0, "the local segment is kept");
    let kept = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy() == "seg-000000000001.jsonl");
    assert!(kept, "the segment file is still in the spool");
    let r = m.root().get(&key).await;
    assert!(r.status.is_success());
    assert_eq!(r.body, foreign, "the existing object is unchanged");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn writer_credential_cannot_read_or_delete() {
    let m = Versitygw::start().await;
    let dir = tempfile::tempdir().unwrap();
    let sink = S3AuditSink::start(m.config(dir.path()), Arc::new(SystemClock)).unwrap();
    sink.emit(ev(0, OffsetDateTime::now_utc()));
    drained(&sink, Duration::from_secs(30)).await;
    let key = m.auditor().list("events/").await.remove(0);
    let w = m.writer();

    let r = w.get(&key).await;
    assert_eq!(r.status, 403, "GET as the writer: {}", r.text());
    let r = w.delete(&key).await;
    assert_eq!(r.status, 403, "DELETE as the writer: {}", r.text());
    let version = m.root().version_id(&key).await.expect("a versioned object");
    let r = w.delete_version(&key, &version).await;
    assert_eq!(
        r.status,
        403,
        "DELETE of the version as the writer: {}",
        r.text()
    );

    let before = m.root().get_retention(&key).await.text();
    let shorter = (OffsetDateTime::now_utc() + time::Duration::days(1))
        .replace_nanosecond(0)
        .unwrap()
        .format(&Rfc3339)
        .unwrap();
    // The writer policy allows s3:PutObjectRetention (a PUT with lock headers needs it), so
    // the refusal must come from compliance mode.
    let r = w.put_retention(&key, &shorter).await;
    assert_eq!(
        r.status,
        403,
        "shortening the retention as the writer: {}",
        r.text()
    );
    assert_eq!(m.root().get_retention(&key).await.text(), before);
    assert_eq!(
        m.root().get(&key).await.status,
        200,
        "the object is still there"
    );
}

/// `sigillr audit verify`'s reader: as the audit role it lists the instance's objects, reads
/// them in order and verifies the chain; the writer credential cannot list.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: versitygw"]
async fn audit_verify_reads_the_chain_as_auditor() {
    use secrecy::SecretString;
    use sigillr_audit::{S3Reader, Verified, VerifyError};
    use support::versitygw::{AUDITOR_KEY, AUDITOR_SECRET, BUCKET, WRITER_KEY, WRITER_SECRET};

    let m = Versitygw::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = m.config(dir.path());
    cfg.batch_max_bytes = 600;
    let sink = S3AuditSink::start(cfg, Arc::new(SystemClock)).unwrap();
    let now = OffsetDateTime::now_utc();
    for i in 0..7 {
        sink.emit(ev(i, now));
    }
    drained(&sink, Duration::from_secs(30)).await;

    let reader = |key: &str, secret: &str| {
        S3Reader::new(
            m.endpoint.clone(),
            BUCKET,
            "us-east-1",
            key,
            &SecretString::from(secret.to_owned()),
        )
        .unwrap()
    };
    let auditor = reader(AUDITOR_KEY, AUDITOR_SECRET);
    assert!(auditor.instance_keys(sink.instance()).await.unwrap().len() > 1);
    assert_eq!(
        auditor.verify_instance(sink.instance()).await.unwrap(),
        Verified {
            events: 7,
            last_seq: 7
        }
    );
    let writer = reader(WRITER_KEY, WRITER_SECRET);
    assert!(matches!(
        writer.verify_instance(sink.instance()).await,
        Err(VerifyError::Store(_))
    ));
}

//! FEAT-017 at the private-store level: `revocation_inputs` and `ca_status` against PostgreSQL,
//! and a `RevocationChecker` sharing its answers through `ca_status`. The login-level tests
//! (`GET /me` answering 503) are in `crates/sigillr/tests/all/ca_revocation.rs` (T6).
//! Every test here needs PostgreSQL (`make test-pg`).

use std::path::PathBuf;
use std::sync::Arc;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use secrecy::SecretString;
use sigillr_model::{Clock, FixedClock, UserId};
use sigillr_pki::cert::PresentedChain;
use sigillr_pki::parse_client_cert;
use sigillr_pki::revocation::fetch::FixtureFetch;
use sigillr_pki::revocation::{
    CaStatus, CaStatusRow, CrlReason, RevocationChecker, RevocationConfig, RevocationInputs,
    RevocationSubject, RowStatus, SharedStatus, Source,
};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

const OCSP_URL: &str = "http://ocsp.sigillr-test.invalid/";
const CRL_URL: &str = "http://crl.sigillr-test.invalid/int.crl";
const OCSP_HOST: &str = "ocsp.sigillr-test.invalid";
const CRL_HOST: &str = "crl.sigillr-test.invalid";

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../sigillr/tests/all/fixtures/pki")
        .join(name)
}

fn cert_der(name: &str) -> Vec<u8> {
    CertificateDer::from_pem_file(fixture(&format!("{name}.cert.pem")))
        .expect("fixture")
        .to_vec()
}

fn bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).expect("fixture")
}

/// The fixture epoch: the OCSP responses' thisUpdate.
fn epoch() -> OffsetDateTime {
    let text = std::fs::read_to_string(fixture("revocation.epoch")).expect("epoch");
    OffsetDateTime::parse(text.trim(), &Rfc3339).expect("RFC 3339 epoch")
}

/// The stored inputs of a fixture leaf issued by `int`, bound to `user`.
fn inputs(leaf: &str, user: &str) -> RevocationInputs {
    let chain = PresentedChain {
        leaf: CertificateDer::from(cert_der(leaf)),
        intermediates: Vec::new(),
    };
    let cert = parse_client_cert(&chain).expect("leaf parses");
    RevocationInputs {
        fingerprint: cert.fingerprint,
        user_id: UserId::from_registry(user).expect("user id"),
        serial: cert.serial.clone(),
        issuer_der: cert_der("int"),
        ocsp_urls: cert.ocsp_urls.iter().map(|u| u.to_string()).collect(),
        crl_urls: cert.crl_urls.iter().map(|u| u.to_string()).collect(),
        cert_not_after: epoch() + time::Duration::days(365),
        created_at: epoch(),
    }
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

fn checker(fetch: Arc<FixtureFetch>, store: &PrivateStore) -> RevocationChecker {
    let clock = FixedClock::new(epoch() + time::Duration::minutes(1));
    RevocationChecker::new(
        RevocationConfig::default(),
        fetch,
        Arc::new(store.ca_status()),
        clock as Arc<dyn Clock>,
    )
}

/// R-2 at this level: with no fresh answer from OCSP or the CRL, the check of a bound key (from
/// its `revocation_inputs`, as the sweep and `check_bound` build it) is `Unknown`, and the shared
/// `ca_status` row says `unknown`. (a) both hosts down; (b) OCSP down and only a stale CRL;
/// (c) a response signed by an unrelated key. The refusal (`503 certificate_status_unknown`) and
/// "no registry commit" are checked at login level in T6.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn no_fresh_answer_refuses_and_reports_unknown() {
    let db = TestDb::new();
    let s = store(&db).await;
    let row = inputs("ca_good", "alice");
    s.revocation_inputs().put(&row).await.expect("put inputs");
    let stored = s
        .revocation_inputs()
        .get(&row.fingerprint)
        .await
        .expect("get inputs")
        .expect("a row");
    assert_eq!(stored, row);
    let subject = RevocationSubject::from_inputs(&stored).expect("subject");

    let both_down = FixtureFetch::new();
    both_down.set_down(OCSP_HOST, true);
    both_down.set_down(CRL_HOST, true);

    let stale_crl = FixtureFetch::new();
    stale_crl.set_down(OCSP_HOST, true);
    stale_crl.serve(CRL_URL, bytes("int_stale.crl"));

    let unrelated = FixtureFetch::new();
    unrelated.serve_ocsp_for(
        OCSP_URL,
        &row.serial,
        bytes("ocsp_good_ca_good_unrelated.der"),
    );
    unrelated.set_down(CRL_HOST, true);

    for (case, fetch) in [("a", both_down), ("b", stale_crl), ("c", unrelated)] {
        let status = checker(fetch, &s).check(&subject, None).await;
        assert!(
            matches!(status, CaStatus::Unknown { .. }),
            "case {case}: {status:?}"
        );
        let shared = s
            .ca_status()
            .get(&row.fingerprint)
            .await
            .expect("load")
            .expect("a ca_status row");
        assert_eq!(shared.status, RowStatus::Unknown, "case {case}");
        assert_eq!(shared.fresh_until, None, "case {case}: never reusable");
        assert_eq!(shared.source, None, "case {case}");
    }
}

/// `ca_status` stores each answer, takes `user_id` from `revocation_inputs`, writes nothing for
/// a key with no inputs, and both tables go with `delete_user`.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_status_round_trips_and_goes_with_delete_user() {
    let db = TestDb::new();
    let s = store(&db).await;
    let alice = inputs("ca_revoked", "alice");
    let bob = inputs("ca_good", "bob");
    s.revocation_inputs().put(&alice).await.expect("put");
    s.revocation_inputs().put(&bob).await.expect("put");
    assert_eq!(
        s.revocation_inputs()
            .get_many(&[alice.fingerprint, bob.fingerprint])
            .await
            .expect("get_many")
            .len(),
        2
    );

    let t = epoch();
    let revoked = CaStatusRow {
        status: RowStatus::Revoked,
        source: Some(Source::Ocsp),
        checked_at: t,
        fresh_until: Some(t + time::Duration::hours(1)),
        revoked_at: Some(t - time::Duration::days(1)),
        reason: Some(CrlReason::KeyCompromise),
        serial: Some(alice.serial.clone()),
    };
    let table = s.ca_status();
    table
        .save(&alice.fingerprint, &revoked)
        .await
        .expect("save");
    assert_eq!(
        table.load(&alice.fingerprint).await.expect("load"),
        Some(revoked.clone())
    );
    let good = CaStatusRow {
        status: RowStatus::Good,
        source: Some(Source::Crl),
        checked_at: t,
        fresh_until: Some(t + time::Duration::minutes(30)),
        revoked_at: None,
        reason: None,
        serial: Some(bob.serial.clone()),
    };
    table.save(&bob.fingerprint, &good).await.expect("save");
    // Replacing the row keeps one row per key.
    table.save(&bob.fingerprint, &good).await.expect("again");
    assert_eq!(
        table.load(&bob.fingerprint).await.expect("load"),
        Some(good)
    );

    // No inputs row: nothing written, and no error.
    let unbound = inputs("ca_unknown", "carol");
    assert!(
        !table
            .put(&unbound.fingerprint, &revoked)
            .await
            .expect("put")
    );
    assert_eq!(table.load(&unbound.fingerprint).await.expect("load"), None);

    // delete_user finds both tables by their user_id column.
    assert_eq!(s.delete_user(&alice.user_id).await.expect("delete_user"), 2);
    assert_eq!(
        s.revocation_inputs()
            .get(&alice.fingerprint)
            .await
            .expect("get"),
        None
    );
    assert_eq!(table.load(&alice.fingerprint).await.expect("load"), None);
    assert!(table.load(&bob.fingerprint).await.expect("load").is_some());
}

/// FTR-011 T1: the row keeps the serial of the certificate its answer is about, a replacement
/// for another certificate over the same key replaces the serial too, and a legacy row (serial
/// NULL, written before the column) reads back as `None` and is never reused.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_status_row_keeps_serial() {
    let db = TestDb::new();
    let s = store(&db).await;
    let alice = inputs("ca_good", "alice");
    s.revocation_inputs().put(&alice).await.expect("put");
    let t = epoch();
    let row = CaStatusRow {
        status: RowStatus::Revoked,
        source: Some(Source::Ocsp),
        checked_at: t,
        fresh_until: Some(t + time::Duration::hours(1)),
        revoked_at: Some(t - time::Duration::days(1)),
        reason: Some(CrlReason::Superseded),
        serial: Some(alice.serial.clone()),
    };
    let table = s.ca_status();
    table.save(&alice.fingerprint, &row).await.expect("save");
    let back = table
        .load(&alice.fingerprint)
        .await
        .expect("load")
        .expect("row");
    assert_eq!(back.serial.as_deref(), Some(alice.serial.as_slice()));
    assert!(back.reusable_status(t, "CN=int", &alice.serial).is_some());
    let mut other = alice.serial.clone();
    other.push(0x01);
    assert!(
        back.reusable_status(t, "CN=int", &other).is_none(),
        "not reused for another certificate over the key"
    );

    // A renewed certificate's answer replaces the row, serial included.
    let renewed = CaStatusRow {
        status: RowStatus::Good,
        source: Some(Source::Ocsp),
        revoked_at: None,
        reason: None,
        serial: Some(other.clone()),
        ..row.clone()
    };
    table
        .save(&alice.fingerprint, &renewed)
        .await
        .expect("save");
    assert_eq!(
        table.load(&alice.fingerprint).await.expect("load"),
        Some(renewed)
    );

    // A legacy row: NULL serial reads back as None and is not reused.
    let legacy = CaStatusRow {
        serial: None,
        ..row
    };
    table.save(&alice.fingerprint, &legacy).await.expect("save");
    let back = table
        .load(&alice.fingerprint)
        .await
        .expect("load")
        .expect("row");
    assert_eq!(back.serial, None);
    assert!(back.reusable_status(t, "CN=int", &alice.serial).is_none());
}

/// FTR-013: a hold's row is written only for the recorded serial of a key with inputs; a repeat
/// keeps `held_since` and moves `last_seen_at` and `source`; `lift` removes it; `state` joins it
/// with the fresh `ca_status` row, and a stale row leaves the key suspended.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn ca_holds_put_keeps_held_since() {
    use sigillr_private::HoldReason;
    let db = TestDb::new();
    let s = store(&db).await;
    let alice = inputs("ca_good", "alice");
    s.revocation_inputs().put(&alice).await.expect("put");
    let holds = s.ca_holds();
    let t = epoch();
    let fp = &alice.fingerprint;

    // Another serial, or a key with no inputs: nothing stored.
    let mut other = alice.serial.clone();
    other.push(0x01);
    assert!(
        !holds
            .put_held(fp, &other, HoldReason::CertificateHold, &Source::Ocsp, t)
            .await
            .expect("put_held")
    );
    let unbound = inputs("ca_unknown", "carol");
    assert!(
        !holds
            .put_held(
                &unbound.fingerprint,
                &unbound.serial,
                HoldReason::CertificateHold,
                &Source::Ocsp,
                t
            )
            .await
            .expect("put_held")
    );
    assert_eq!(holds.count().await.expect("count"), 0);

    assert!(
        holds
            .put_held(
                fp,
                &alice.serial,
                HoldReason::CertificateHold,
                &Source::Ocsp,
                t
            )
            .await
            .expect("put_held"),
        "first sighting inserts"
    );
    let later = t + time::Duration::hours(2);
    assert!(
        !holds
            .put_held(
                fp,
                &alice.serial,
                HoldReason::CertificateHold,
                &Source::Crl,
                later
            )
            .await
            .expect("put_held"),
        "a repeat is an update"
    );
    let row = holds.get(fp).await.expect("get").expect("row");
    assert_eq!(row.held_since, t);
    assert_eq!(row.last_seen_at, later);
    assert_eq!(row.source, Source::Crl);
    assert_eq!(row.hold_reason, HoldReason::CertificateHold);
    assert_eq!(row.serial, alice.serial);
    assert_eq!(row.user_id, alice.user_id);
    assert_eq!(holds.count().await.expect("count"), 1);

    // The joined read: suspended with no ca_status row; with a fresh held row; with a stale one.
    let table = s.ca_status();
    let st = table.state(fp, t).await.expect("state");
    assert!(st.suspended);
    assert_eq!(st.fresh, None);
    let held = CaStatusRow {
        status: RowStatus::Revoked,
        source: Some(Source::Ocsp),
        checked_at: t,
        fresh_until: Some(t + time::Duration::hours(1)),
        revoked_at: Some(t),
        reason: Some(CrlReason::CertificateHold),
        serial: Some(alice.serial.clone()),
    };
    table.save(fp, &held).await.expect("save");
    let st = table.state(fp, t).await.expect("state");
    assert!(st.suspended);
    assert_eq!(st.fresh, Some(held));
    let st = table.state(fp, later).await.expect("state");
    assert!(st.suspended, "a stale answer leaves the key suspended");
    assert_eq!(st.fresh, None);

    assert!(holds.lift(fp).await.expect("lift"));
    assert!(!holds.lift(fp).await.expect("lift again"));
    assert_eq!(holds.get(fp).await.expect("get"), None);
    assert!(!table.state(fp, t).await.expect("state").suspended);
    let nothing = table.state(&unbound.fingerprint, t).await.expect("state");
    assert!(!nothing.suspended);
    assert_eq!(nothing.fresh, None);
}

/// FTR-013: `delete_user` removes the user's holds with their other private data.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn delete_user_removes_holds() {
    use sigillr_private::HoldReason;
    let db = TestDb::new();
    let s = store(&db).await;
    let alice = inputs("ca_good", "alice");
    let bob = inputs("ca_revoked", "bob");
    for i in [&alice, &bob] {
        s.revocation_inputs().put(i).await.expect("put");
        assert!(
            s.ca_holds()
                .put_held(
                    &i.fingerprint,
                    &i.serial,
                    HoldReason::CertificateHold,
                    &Source::Ocsp,
                    epoch()
                )
                .await
                .expect("put_held")
        );
    }
    // alice: her inputs row and her hold.
    assert_eq!(s.delete_user(&alice.user_id).await.expect("delete_user"), 2);
    assert_eq!(
        s.ca_holds().get(&alice.fingerprint).await.expect("get"),
        None
    );
    assert!(
        s.ca_holds()
            .get(&bob.fingerprint)
            .await
            .expect("get")
            .is_some()
    );
    assert_eq!(s.ca_holds().count().await.expect("count"), 1);
}

/// FTR-011 T2: a renewal deletes the old certificate's rows. `revocation_inputs.delete` removes
/// the identity's row (and not another identity's), and `ca_status.delete` removes the answer.
#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn revocation_inputs_delete_removes_row() {
    let db = TestDb::new();
    let s = store(&db).await;
    let alice = inputs("ca_good", "alice");
    s.revocation_inputs().put(&alice).await.expect("put");
    let t = epoch();
    let row = CaStatusRow {
        status: RowStatus::Good,
        source: Some(Source::Ocsp),
        checked_at: t,
        fresh_until: Some(t + time::Duration::hours(1)),
        revoked_at: None,
        reason: None,
        serial: Some(alice.serial.clone()),
    };
    s.ca_status()
        .save(&alice.fingerprint, &row)
        .await
        .expect("save");

    let bob = UserId::from_registry("bob").expect("user_id");
    assert!(
        !s.revocation_inputs()
            .delete(&alice.fingerprint, &bob)
            .await
            .expect("delete"),
        "another identity's row is kept"
    );
    assert!(
        s.revocation_inputs()
            .delete(&alice.fingerprint, &alice.user_id)
            .await
            .expect("delete")
    );
    assert_eq!(
        s.revocation_inputs()
            .get(&alice.fingerprint)
            .await
            .expect("get"),
        None
    );
    assert!(
        s.ca_status()
            .delete(&alice.fingerprint)
            .await
            .expect("delete")
    );
    assert_eq!(
        s.ca_status().load(&alice.fingerprint).await.expect("load"),
        None
    );
    assert!(
        !s.ca_status()
            .delete(&alice.fingerprint)
            .await
            .expect("again")
    );
}

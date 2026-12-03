//! FTR-030: an organisation proves control of a domain (R-2, R-3, R-6, R-9), with a fake
//! checker over a temporary registry and a PostgreSQL test database (`make test-pg`).

mod support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use sigillr_account::domain_proof::{
    self, CheckFault, DomainChecker, DomainProofConfig, DomainProofError, LAPSE, Method, Probe,
    ProofState, VERIFY,
};
use sigillr_account::notice::{CURRENT, NoticeAck, NoticeRequired};
use sigillr_account::{AccountConfig, AccountDeps, LoggedIn, Scheduler};
use sigillr_model::{
    Fingerprint, IdentityRecord, Kind, MemoryAuditSink, OpKind, OpRecord, Proof, ProofBasis,
    Proofing, UserId, effective_proofing, to_yaml,
};
use sigillr_private::DomainProofState;
use sigillr_store::StoreError;
use sigillr_testkit::fixtures::register_request;
use support::{Env, NOW};
use time::Duration;

/// A checker answering from maps: TXT strings by name, file bodies by domain; anything else is
/// `NotFound`.
#[derive(Default)]
struct FakeChecker {
    txt: Mutex<HashMap<String, Result<Vec<String>, CheckFault>>>,
    file: Mutex<HashMap<String, Result<Vec<u8>, CheckFault>>>,
}

impl FakeChecker {
    fn serve_txt(&self, domain: &str, values: &[&str]) {
        self.txt.lock().unwrap().insert(
            format!("_sigillr.{domain}"),
            Ok(values.iter().map(|v| (*v).to_owned()).collect()),
        );
    }
    fn serve_file(&self, domain: &str, body: &str) {
        self.file
            .lock()
            .unwrap()
            .insert(domain.to_owned(), Ok(body.as_bytes().to_vec()));
    }
    fn fail(&self, domain: &str, fault: CheckFault) {
        self.txt
            .lock()
            .unwrap()
            .insert(format!("_sigillr.{domain}"), Err(fault));
        self.file
            .lock()
            .unwrap()
            .insert(domain.to_owned(), Err(fault));
    }
    fn clear(&self) {
        self.txt.lock().unwrap().clear();
        self.file.lock().unwrap().clear();
    }
}

#[async_trait]
impl DomainChecker for FakeChecker {
    async fn txt(&self, name: &str) -> Result<Vec<String>, CheckFault> {
        self.txt
            .lock()
            .unwrap()
            .get(name)
            .cloned()
            .unwrap_or(Err(CheckFault::NotFound))
    }
    async fn well_known(&self, domain: &str) -> Result<Vec<u8>, CheckFault> {
        self.file
            .lock()
            .unwrap()
            .get(domain)
            .cloned()
            .unwrap_or(Err(CheckFault::NotFound))
    }
}

/// An identity registered for the tests, and a login as it.
struct Who {
    id: UserId,
    login: LoggedIn,
}

struct T {
    env: Env,
    d: AccountDeps,
    fake: Arc<FakeChecker>,
    audit: Arc<MemoryAuditSink>,
    /// The organisation (its own login), an admin member, a plain member, an outsider.
    org: Who,
    admin: Who,
    member: Who,
    outsider: Who,
}

fn login_of(id: &UserId, key: Fingerprint) -> LoggedIn {
    LoggedIn {
        user_id: id.clone(),
        key_fingerprint: key,
        cert_der_sha256: [0; 32],
        cert_not_after: NOW + Duration::days(365),
        proofing: Proofing::SelfAsserted,
        auth_time: NOW,
        notices: Vec::new(),
    }
}

fn register(env: &Env, i: usize, kind: Kind, notice: Option<u32>) -> Who {
    let mut req = register_request(i, NOW);
    req.kind = kind;
    req.notice_version = notice;
    let (id, key) = (req.user_id.clone(), req.key.fingerprint);
    env.deps.registry.register(req, NOW).expect("register");
    Who {
        login: login_of(&id, key),
        id,
    }
}

/// An organisation `org_i` with `admin_i` as an admin member and `member_i` as a plain member.
fn make_org(env: &Env, org_i: usize, admin: &UserId, member: &UserId) -> Who {
    let org = register(env, org_i, Kind::Organisation, Some(CURRENT.version));
    let (a, m) = (admin.clone(), member.clone());
    env.deps
        .registry
        .commit(&org.id, NOW, move |e| {
            let mut r = e.identity().expect("org").clone();
            let mut members = vec![a.clone(), m];
            members.sort();
            r.members = members;
            r.admins = vec![a];
            e.put_identity(r)
        })
        .expect("members");
    org
}

async fn setup() -> T {
    setup_with(AccountConfig::default(), Some(CURRENT.version)).await
}

async fn setup_with(cfg: AccountConfig, admin_notice: Option<u32>) -> T {
    let env = Env::new().await;
    let admin = register(&env, 2, Kind::Person, admin_notice);
    let member = register(&env, 3, Kind::Person, Some(CURRENT.version));
    let outsider = register(&env, 4, Kind::Person, Some(CURRENT.version));
    let org = make_org(&env, 1, &admin.id, &member.id);
    let fake = Arc::new(FakeChecker::default());
    let audit = Arc::new(MemoryAuditSink::new());
    let mut d = env.deps.clone();
    d.cfg = Arc::new(cfg);
    d.audit = audit.clone();
    d.domain_checker = Some(fake.clone());
    T {
        env,
        d,
        fake,
        audit,
        org,
        admin,
        member,
        outsider,
    }
}

impl T {
    fn head(&self) -> sigillr_model::CommitId {
        self.d.registry.head()
    }
    fn record(&self, id: &UserId) -> IdentityRecord {
        self.dir(id).0
    }
    fn dir(&self, id: &UserId) -> (IdentityRecord, Vec<OpRecord>) {
        let snap = self
            .d
            .reader
            .snapshot(self.d.reader.head().expect("head"))
            .expect("snapshot");
        let dir = snap.identity(id).expect("read").expect("exists");
        (dir.identity, dir.ops)
    }
    fn ops_of(&self, id: &UserId, kind: &OpKind) -> Vec<OpRecord> {
        self.dir(id)
            .1
            .into_iter()
            .filter(|o| &o.op == kind)
            .collect()
    }
    fn advance(&self, by: Duration) {
        self.env.clock.advance(by);
    }
    async fn row(&self, org: &UserId) -> Option<sigillr_private::DomainProofRow> {
        self.d.private.domain_proofs().get(org).await.expect("row")
    }
    /// Begins and verifies `domain` for the organisation (its own login) by DNS.
    async fn verified(&self, domain: &str) {
        let c = domain_proof::begin(&self.d, &self.org.login, &self.org.id, domain)
            .await
            .expect("begin");
        self.fake.serve_txt(domain, &[&c.dns_value]);
        domain_proof::verify(&self.d, &self.org.login, &self.org.id, None)
            .await
            .expect("verify");
    }
    async fn tick(&self) -> domain_proof::TickReport {
        domain_proof::tick(&self.d).await.expect("tick")
    }
}

/// R-2: the challenge read back by DNS or from the well-known file verifies the organisation.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_verifies_organisation() {
    // DNS, by the organisation's own login.
    let t = setup().await;
    let c = domain_proof::begin(&t.d, &t.org.login, &t.org.id, "Example.ORG")
        .await
        .expect("begin");
    assert_eq!(c.domain, "example.org");
    assert_eq!(c.token.len(), 26);
    assert_eq!(c.dns_name, "_sigillr.example.org");
    assert_eq!(c.dns_value, format!("sigillr-verify={}", c.token));
    assert_eq!(c.url, "https://example.org/.well-known/sigillr-verify.txt");
    assert_eq!(c.expires_at, NOW + Duration::days(7));
    t.fake.serve_txt(
        "example.org",
        &["v=spf1 -all", &format!(" {} ", c.dns_value)],
    );
    assert_eq!(
        domain_proof::probe(t.fake.as_ref(), "example.org", &c.token).await,
        Probe::Proven(Method::Dns)
    );
    let view = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None)
        .await
        .expect("verify");
    assert_eq!(view.state, ProofState::Verified);
    assert_eq!(view.expires_at, Some(NOW + Duration::days(90)));
    let r = t.record(&t.org.id);
    assert_eq!(r.proofing, Proofing::Verified);
    assert_eq!(
        r.proof,
        Some(Proof {
            basis: ProofBasis::Domain,
            basis_ref: "example.org".into(),
            verified_at: NOW,
            expires_at: NOW + Duration::days(90),
        })
    );
    assert_eq!(t.ops_of(&t.org.id, &VERIFY).len(), 1);
    let events = t.audit.events();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == domain_proof::ORG_DOMAIN_VERIFIED)
            .count(),
        1
    );
    let row = t.row(&t.org.id).await.expect("row");
    assert_eq!(row.state, DomainProofState::Verified);

    // The well-known file, by an admin member.
    let t = setup().await;
    let c = domain_proof::begin(&t.d, &t.admin.login, &t.org.id, "team.example.net")
        .await
        .expect("begin");
    t.fake
        .serve_file("team.example.net", &format!("{}\n", c.file_body));
    let view = domain_proof::verify(&t.d, &t.admin.login, &t.org.id, None)
        .await
        .expect("verify");
    assert_eq!(view.domain, "team.example.net");
    assert_eq!(t.record(&t.org.id).proofing, Proofing::Verified);
    let op = &t.ops_of(&t.org.id, &VERIFY)[0];
    let yaml = String::from_utf8(to_yaml(op)).expect("utf-8");
    assert!(
        yaml.contains(t.admin.id.as_str()),
        "the acting admin: {yaml}"
    );
}

/// R-2: another value, no value or an unreachable domain is not proven, and nothing is
/// committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_wrong_token_refused() {
    let t = setup().await;
    domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    let head = t.head();
    t.fake
        .serve_txt("example.org", &["sigillr-verify=someoneelse"]);
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(
        matches!(r, Err(DomainProofError::NotProven(Probe::Mismatch))),
        "{r:?}"
    );
    t.fake.clear();
    t.advance(Duration::seconds(61));
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(
        matches!(r, Err(DomainProofError::NotProven(Probe::Absent))),
        "{r:?}"
    );
    for fault in [
        CheckFault::Timeout,
        CheckFault::Refused,
        CheckFault::Unreachable,
    ] {
        t.fake.fail("example.org", fault);
        t.advance(Duration::seconds(61));
        let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
        assert!(
            matches!(r, Err(DomainProofError::NotProven(Probe::Unreachable))),
            "{fault:?}: {r:?}"
        );
    }
    assert_eq!(t.head(), head, "nothing committed");
    assert_eq!(t.record(&t.org.id).proofing, Proofing::SelfAsserted);
    assert_eq!(
        t.row(&t.org.id).await.expect("row").state,
        DomainProofState::Pending
    );
}

/// R-2: a domain that is not a domain is refused and nothing is stored.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_refuses_a_bad_domain() {
    let t = setup().await;
    for bad in [
        "10.0.0.1",
        "alice@example.org",
        "https://example.org/x",
        "example",
        "",
    ] {
        let r = domain_proof::begin(&t.d, &t.org.login, &t.org.id, bad).await;
        assert!(
            matches!(r, Err(DomainProofError::BadDomain(_))),
            "{bad:?}: {r:?}"
        );
    }
    assert!(t.row(&t.org.id).await.is_none());
}

/// R-2, R-6: a plain member and an outsider are refused; the organisation's login and an admin
/// member may act.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_needs_an_admin() {
    let t = setup().await;
    for who in [&t.member.login, &t.outsider.login] {
        let r = domain_proof::begin(&t.d, who, &t.org.id, "example.org").await;
        assert!(matches!(r, Err(DomainProofError::NotAdmin)), "{r:?}");
        let r = domain_proof::verify(&t.d, who, &t.org.id, None).await;
        assert!(matches!(r, Err(DomainProofError::NotAdmin)), "{r:?}");
        let r = domain_proof::status(&t.d, who, &t.org.id).await;
        assert!(matches!(r, Err(DomainProofError::NotAdmin)), "{r:?}");
        let r = domain_proof::remove(&t.d, who, &t.org.id, None).await;
        assert!(matches!(r, Err(DomainProofError::NotAdmin)), "{r:?}");
    }
    assert!(t.row(&t.org.id).await.is_none());
    domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("the organisation's login");
    domain_proof::begin(&t.d, &t.admin.login, &t.org.id, "example.org")
        .await
        .expect("an admin member");
    let v = domain_proof::status(&t.d, &t.admin.login, &t.org.id)
        .await
        .expect("status")
        .expect("pending");
    assert_eq!(v.state, ProofState::Pending);
}

/// R-2: while one organisation holds a domain, another cannot verify it; once removed, it can.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_already_verified_for_another_organisation_refused() {
    let t = setup().await;
    let other = make_org(&t.env, 5, &t.member.id, &t.outsider.id);
    let c1 = domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("begin 1");
    let c2 = domain_proof::begin(&t.d, &other.login, &other.id, "example.org")
        .await
        .expect("begin 2");
    t.fake
        .serve_txt("example.org", &[&c1.dns_value, &c2.dns_value]);
    domain_proof::verify(&t.d, &t.org.login, &t.org.id, None)
        .await
        .expect("first verifies");
    let head = t.head();
    let r = domain_proof::verify(&t.d, &other.login, &other.id, None).await;
    assert!(matches!(r, Err(DomainProofError::DomainTaken)), "{r:?}");
    assert_eq!(t.head(), head, "no commit");
    assert_eq!(t.record(&other.id).proofing, Proofing::SelfAsserted);

    domain_proof::remove(&t.d, &t.org.login, &t.org.id, None)
        .await
        .expect("remove");
    assert_eq!(t.record(&t.org.id).proofing, Proofing::SelfAsserted);
    assert_eq!(t.ops_of(&t.org.id, &LAPSE).len(), 1);
    t.advance(Duration::seconds(61));
    domain_proof::verify(&t.d, &other.login, &other.id, None)
        .await
        .expect("the second verifies once the first is removed");
    assert_eq!(t.record(&other.id).proofing, Proofing::Verified);
}

/// R-2: the record, the op and the audit event carry the domain and the dates, never the token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn verification_publishes_domain_dates_and_no_token() {
    let t = setup().await;
    let c = domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    t.fake.serve_file("example.org", &c.file_body);
    domain_proof::verify(&t.d, &t.org.login, &t.org.id, None)
        .await
        .expect("verify");
    let rec = String::from_utf8(to_yaml(&t.record(&t.org.id))).expect("utf-8");
    let op = String::from_utf8(to_yaml(&t.ops_of(&t.org.id, &VERIFY)[0])).expect("utf-8");
    let event = format!(
        "{:?}",
        t.audit
            .events()
            .into_iter()
            .find(|e| e.kind == domain_proof::ORG_DOMAIN_VERIFIED)
            .expect("event")
    );
    let end = sigillr_model::format::rfc3339(NOW + Duration::days(90)).expect("rfc3339");
    for (what, text) in [("identity.yaml", &rec), ("op", &op)] {
        assert!(text.contains("example.org"), "{what}: {text}");
        assert!(text.contains(&end), "{what}: {text}");
        assert!(!text.contains(&c.token), "{what} holds the token: {text}");
    }
    assert!(rec.contains("verified_at"), "{rec}");
    assert!(event.contains("example.org"), "{event}");
    assert!(!event.contains(&c.token), "{event}");
}

/// R-2: with a stale notice and no acknowledgement nothing is committed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn verification_needs_the_permanence_acknowledgement() {
    let t = setup_with(AccountConfig::default(), Some(CURRENT.version - 1)).await;
    let c = domain_proof::begin(&t.d, &t.admin.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    t.fake.serve_txt("example.org", &[&c.dns_value]);
    let head = t.head();
    let r = domain_proof::verify(&t.d, &t.admin.login, &t.org.id, None).await;
    assert!(
        matches!(r, Err(DomainProofError::Notice(NoticeRequired::Missing))),
        "{r:?}"
    );
    assert_eq!(t.head(), head, "nothing committed");
    assert_eq!(
        t.row(&t.org.id).await.expect("row").state,
        DomainProofState::Pending
    );
    // The refusal cost no check: the next attempt is not throttled.
    domain_proof::verify(
        &t.d,
        &t.admin.login,
        &t.org.id,
        Some(&NoticeAck::of(&CURRENT)),
    )
    .await
    .expect("acknowledged");
    assert_eq!(t.record(&t.org.id).proofing, Proofing::Verified);
}

/// R-9: the notice acknowledged before the domain is published is the version that names the
/// domain; the earlier version is refused.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_requires_the_domain_notice() {
    assert!(
        CURRENT.text.contains("domain") && CURRENT.line.contains("domain"),
        "the current notice names the domain"
    );
    let previous = CURRENT.version - 1;
    let t = setup_with(AccountConfig::default(), Some(previous)).await;
    let c = domain_proof::begin(&t.d, &t.admin.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    t.fake.serve_txt("example.org", &[&c.dns_value]);
    let old = NoticeAck {
        version: previous,
        sha256: "0".repeat(64),
    };
    let r = domain_proof::verify(&t.d, &t.admin.login, &t.org.id, Some(&old)).await;
    assert!(
        matches!(
            r,
            Err(DomainProofError::Notice(NoticeRequired::Stale { .. }))
        ),
        "{r:?}"
    );
    assert_eq!(t.record(&t.org.id).proof, None);
    domain_proof::verify(
        &t.d,
        &t.admin.login,
        &t.org.id,
        Some(&NoticeAck::of(&CURRENT)),
    )
    .await
    .expect("acknowledged");
    let acks = t.ops_of(&t.admin.id, &OpKind::ACKNOWLEDGE);
    let last = String::from_utf8(to_yaml(acks.last().expect("an acknowledgement"))).unwrap();
    assert!(
        last.contains(&format!("notice_version: {}", CURRENT.version)),
        "{last}"
    );
    assert!(t.record(&t.org.id).proof.is_some());
}

/// R-2: a second manual check within a minute of the first is refused with the time left.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn manual_check_is_throttled() {
    let t = setup().await;
    domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(matches!(r, Err(DomainProofError::NotProven(_))), "{r:?}");
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(
        matches!(r, Err(DomainProofError::TooSoon { retry_after }) if retry_after == Duration::seconds(60)),
        "{r:?}"
    );
    t.advance(Duration::seconds(45));
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(
        matches!(r, Err(DomainProofError::TooSoon { retry_after }) if retry_after == Duration::seconds(15)),
        "{r:?}"
    );
    t.advance(Duration::seconds(15));
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(matches!(r, Err(DomainProofError::NotProven(_))), "{r:?}");
}

/// R-3: failing checks commit nothing for the grace window, then the proof lapses.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_lapses_after_grace() {
    let t = setup().await;
    t.verified("example.org").await;
    t.fake.clear();
    let head = t.head();
    // Day 1 starts the failures; days 2 to 7 stay inside the 7-day grace.
    for day in 1..=7 {
        t.advance(Duration::days(1));
        let r = t.tick().await;
        assert_eq!((r.checked, r.lapsed), (1, 0), "day {day}");
        assert_eq!(t.head(), head, "day {day}: nothing committed");
        assert_eq!(t.record(&t.org.id).proofing, Proofing::Verified);
    }
    let row = t.row(&t.org.id).await.expect("row");
    assert_eq!(row.failing_since, Some(NOW + Duration::days(1)));
    t.advance(Duration::days(1));
    let r = t.tick().await;
    assert_eq!(r.lapsed, 1);
    let lapses = t.ops_of(&t.org.id, &LAPSE);
    assert_eq!(lapses.len(), 1);
    let yaml = String::from_utf8(to_yaml(&lapses[0])).unwrap();
    assert!(
        yaml.contains("check_failed") && yaml.contains("by: service"),
        "{yaml}"
    );
    let rec = t.record(&t.org.id);
    assert_eq!(
        effective_proofing(&rec, t.d.clock.now()),
        Proofing::SelfAsserted
    );
    assert_eq!(rec.proof, None);
    assert!(t.row(&t.org.id).await.is_none());
}

/// R-3: a failing check then a passing one clears the failure and commits nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_survives_a_failure_inside_grace() {
    let t = setup().await;
    t.verified("example.org").await;
    let served = t.fake.txt.lock().unwrap().clone();
    let head = t.head();
    t.fake.fail("example.org", CheckFault::Timeout);
    t.advance(Duration::days(1));
    t.tick().await;
    assert!(t.row(&t.org.id).await.expect("row").failing_since.is_some());
    *t.fake.txt.lock().unwrap() = served;
    t.fake.file.lock().unwrap().clear();
    t.advance(Duration::days(1));
    t.tick().await;
    let row = t.row(&t.org.id).await.expect("row");
    assert_eq!(row.failing_since, None);
    assert_eq!(row.last_ok_at, Some(NOW + Duration::days(2)));
    assert_eq!(t.head(), head, "no commit");
}

/// R-3: a passing check renews the proof once it has 7 days left; earlier checks commit
/// nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_renews_before_expiry() {
    let t = setup().await;
    t.verified("example.org").await;
    let head = t.head();
    for day in [1, 40, 82] {
        t.env.clock.set(NOW + Duration::days(day));
        let r = t.tick().await;
        assert_eq!(r.renewed, 0, "day {day}");
    }
    assert_eq!(t.head(), head, "nothing committed before the last 7 days");
    let day83 = NOW + Duration::days(83);
    t.env.clock.set(day83);
    let r = t.tick().await;
    assert_eq!(r.renewed, 1);
    let verifies = t.ops_of(&t.org.id, &VERIFY);
    assert_eq!(verifies.len(), 2);
    let yaml = String::from_utf8(to_yaml(&verifies[1])).unwrap();
    assert!(
        yaml.contains("renewed: true") && yaml.contains("by: service"),
        "{yaml}"
    );
    let proof = t.record(&t.org.id).proof.expect("proof");
    assert_eq!(proof.expires_at, day83 + Duration::days(90));
    assert_eq!(
        t.row(&t.org.id).await.expect("row").expires_at,
        Some(day83 + Duration::days(90))
    );
}

/// R-3: when the renewal cannot be committed, the job retries at each check and lapses the
/// proof (`expired`) once its end has passed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_lapses_at_expiry_if_not_renewed() {
    let t = setup().await;
    t.verified("example.org").await;
    // An injected store error: a renewed proof of no length is refused by the write check.
    let cfg = AccountConfig {
        domain_proof: DomainProofConfig {
            life: Duration::ZERO,
            ..DomainProofConfig::default()
        },
        ..AccountConfig::default()
    };
    let mut job = t.d.clone();
    job.cfg = Arc::new(cfg);
    let head = t.head();
    for day in 83..90 {
        t.env.clock.set(NOW + Duration::days(day));
        let r = domain_proof::tick(&job).await.expect("tick");
        assert_eq!((r.checked, r.renewed, r.lapsed), (1, 0, 0), "day {day}");
    }
    assert_eq!(t.head(), head, "no renewal committed");
    t.env.clock.set(NOW + Duration::days(90));
    let r = domain_proof::tick(&job).await.expect("tick");
    assert_eq!(r.lapsed, 1);
    let lapses = t.ops_of(&t.org.id, &LAPSE);
    let yaml = String::from_utf8(to_yaml(&lapses[0])).unwrap();
    assert!(yaml.contains("expired"), "{yaml}");
    assert_eq!(t.record(&t.org.id).proofing, Proofing::SelfAsserted);
}

/// R-3: a challenge older than 7 days is deleted by the tick; verifying then has no challenge.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn pending_challenge_expires() {
    let t = setup().await;
    domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    t.advance(Duration::days(6));
    assert_eq!(t.tick().await.purged, 0);
    t.advance(Duration::days(1) + Duration::seconds(1));
    assert_eq!(t.tick().await.purged, 1);
    let r = domain_proof::verify(&t.d, &t.org.login, &t.org.id, None).await;
    assert!(matches!(r, Err(DomainProofError::NoChallenge)), "{r:?}");
}

/// R-3: the job runs under `job:domain-proof-recheck`; while another holds it, a run does
/// nothing.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn recheck_job_runs_under_its_lock() {
    let t = setup().await;
    domain_proof::begin(&t.d, &t.org.login, &t.org.id, "example.org")
        .await
        .expect("begin");
    t.advance(Duration::days(8));
    let mut s = Scheduler::new(t.d.private.clone(), t.d.clock.clone());
    let job = domain_proof::recheck_job(Arc::new(t.d.clone()));
    assert_eq!(job.name, domain_proof::JOB);
    assert_eq!(job.every, std::time::Duration::from_secs(15 * 60));
    s.add(job);
    let held =
        t.d.private
            .try_advisory_lock("job:domain-proof-recheck")
            .await
            .expect("lock")
            .expect("free");
    s.run_once(domain_proof::JOB).await.expect("skipped");
    assert!(
        t.row(&t.org.id).await.is_some(),
        "skipped while the lock is held"
    );
    held.release().await.expect("release");
    s.run_once(domain_proof::JOB).await.expect("ran");
    assert!(t.row(&t.org.id).await.is_none(), "the tick ran");
}

/// R-3: a row left behind by a crash between a commit and its update is repaired from the
/// record at the next check.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn job_repairs_a_row_after_a_crash_between_commit_and_update() {
    let t = setup().await;
    t.verified("example.org").await;
    // A renewal committed, then the process stopped before the row was updated.
    let later = NOW + Duration::days(100);
    t.d.registry
        .commit(&t.org.id, NOW, move |e| {
            let mut r = e.identity().expect("org").clone();
            r.proof.as_mut().expect("proof").expires_at = later;
            e.put_identity(r)
        })
        .expect("renewal commit");
    t.advance(Duration::days(1));
    let r = t.tick().await;
    assert_eq!(r.repaired, 1);
    assert_eq!(t.row(&t.org.id).await.expect("row").expires_at, Some(later));
    // A lapse committed, then the process stopped before the row was deleted.
    t.d.registry
        .commit(&t.org.id, NOW, |e| {
            let mut r = e.identity().expect("org").clone();
            r.proofing = Proofing::SelfAsserted;
            r.proof = None;
            e.put_identity(r)
        })
        .expect("lapse commit");
    t.advance(Duration::days(1));
    let r = t.tick().await;
    assert_eq!(r.repaired, 1);
    assert!(t.row(&t.org.id).await.is_none());
}

/// R-6: a person cannot start a domain proof, and a person's record never takes a proof.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn domain_proof_refused_for_a_person() {
    let t = setup().await;
    let r = domain_proof::begin(&t.d, &t.admin.login, &t.admin.id, "example.org").await;
    assert!(
        matches!(r, Err(DomainProofError::NotAnOrganisation)),
        "{r:?}"
    );
    assert!(t.row(&t.admin.id).await.is_none());
    domain_proof_person_stays_self_asserted(&t);
}

/// R-6 (the write check): a person's record with a proof is refused by the registry.
fn domain_proof_person_stays_self_asserted(t: &T) {
    let head = t.head();
    let r = t.d.registry.commit(&t.admin.id, NOW, |e| {
        let mut r = e.identity().expect("person").clone();
        r.proofing = Proofing::Verified;
        r.proof = Some(Proof {
            basis: ProofBasis::Domain,
            basis_ref: "example.org".into(),
            verified_at: NOW,
            expires_at: NOW + Duration::days(90),
        });
        e.put_identity(r)
    });
    assert!(matches!(r, Err(StoreError::ProofingRefused(_))), "{r:?}");
    assert_eq!(t.head(), head);
}

/// DEF-042 R-1: parking a verified organisation leaves a tombstone that is self-asserted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn parking_a_verified_org_lapses_its_proof() {
    let t = setup().await;
    t.verified("example.org").await;
    assert_eq!(t.record(&t.org.id).proofing, Proofing::Verified);
    t.advance(Duration::days(1200));
    let job = sigillr_account::park::park_job(Arc::new(t.d.clone()));
    (job.run)().await.expect("park run");
    let snap =
        t.d.reader
            .snapshot(t.d.reader.head().expect("head"))
            .expect("snapshot");
    let parked = snap
        .parked(&t.org.id)
        .expect("read")
        .expect("the organisation is parked");
    assert_eq!(parked.proofing, Proofing::SelfAsserted);
}

/// DEF-042 R-1: a disable that takes effect leaves an organisation self-asserted with no proof.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn disabling_a_verified_org_lapses_its_proof() {
    let t = setup().await;
    t.verified("example.org").await;
    assert_eq!(t.record(&t.org.id).proofing, Proofing::Verified);
    sigillr_account::disable::request(&t.d, &t.org.login, t.org.id.as_str(), None)
        .await
        .expect("request");
    t.advance(Duration::days(30));
    sigillr_account::disable::complete_due(&t.d)
        .await
        .expect("complete");
    let r = t.record(&t.org.id);
    assert_eq!(r.status, sigillr_model::IdentityStatus::Disabled);
    assert_eq!(r.proofing, Proofing::SelfAsserted);
    assert_eq!(r.proof, None);
}

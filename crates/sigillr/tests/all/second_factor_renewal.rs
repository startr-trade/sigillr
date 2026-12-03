//! FEAT-034: renewing the second factor with the certificate, over the real listener, with the
//! fake Transit server as the KMS and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

#[cfg(unix)] // used only by the Unix-only renewal test
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use sigillr_account::totp::{hotp, step};
use sigillr_model::UserId;
use support::client::{Answer, CertClient, csrf_for};
use support::transit::FakeTransit;
use support::{Options, TestServer};
use time::{Duration, OffsetDateTime};

/// Every log line any test of this binary writes, captured at `trace`.
fn captured_logs() -> Arc<Mutex<Vec<u8>>> {
    static LOGS: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    LOGS.get_or_init(|| {
        // MNT-005: one buffer per process, shared with the other files of tests/all.rs.
        let buf = sigillr_testkit::log_buffer();
        let sink = Arc::clone(&buf);
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Capture(Arc::clone(&sink)))
            .finish();
        // Another file of the same program may have installed its capture already: it writes
        // to the same buffer.
        let _ = tracing::subscriber::set_global_default(subscriber);
        buf
    })
    .clone()
}

struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The Transit settings pointing at `kms`.
fn transit_env(kms: &FakeTransit) -> Vec<(&'static str, String)> {
    vec![
        ("SIGILLR_TRANSIT_ADDR", kms.addr.to_string()),
        (
            "SIGILLR_TRANSIT_TOKEN_FILE",
            kms.token_file.to_str().expect("utf-8").to_owned(),
        ),
        (
            "SIGILLR_TRANSIT_CA_FILE",
            kms.ca_file.to_str().expect("utf-8").to_owned(),
        ),
    ]
}

async fn server(kms: &FakeTransit) -> TestServer {
    TestServer::start_with_env(Options::default(), &transit_env(kms)).await
}

/// Signs `c`'s certificate up as `user_id`.
async fn sign_up(c: &CertClient, user_id: &str) -> UserId {
    let res = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    UserId::from_registry(user_id).expect("user id")
}

/// The base32 secret shown on the enrolment page.
fn secret_b32(html: &str) -> String {
    let at = html
        .find("Or enter this secret by hand")
        .expect("manual-entry secret");
    let rest = &html[at..];
    let start = rest.find("font-mono\">").expect("secret") + 11;
    rest[start..].split('<').next().expect("secret").to_owned()
}

/// The `secret=` of an `otpauth://` URI.
fn secret_of_uri(uri: &str) -> String {
    let q = uri.split_once('?').expect("query").1;
    q.split('&')
        .find_map(|kv| kv.strip_prefix("secret="))
        .expect("secret parameter")
        .to_owned()
}

fn secret_bytes(b32: &str) -> Vec<u8> {
    data_encoding::BASE32_NOPAD
        .decode(b32.as_bytes())
        .expect("base32")
}

/// The code an authenticator shows at `now`.
fn right_code(secret: &[u8], now: OffsetDateTime) -> String {
    format!("{:06}", hotp(secret, step(now)))
}

#[cfg(unix)] // used only by the Unix-only renewal test
/// A well-formed code that matches no step around `now`.
fn wrong_code(secret: &[u8], now: OffsetDateTime) -> String {
    (0u32..)
        .map(|n| format!("{n:06}"))
        .find(|c| sigillr_account::totp::matching_step(secret, c, now).is_none())
        .expect("a wrong code")
}

/// The recovery codes on a codes page.
fn codes_of(html: &str) -> Vec<String> {
    html.split("<code class=\"font-mono\">")
        .skip(1)
        .map(|s| s.split('<').next().expect("code").to_owned())
        .collect()
}

/// Enrols `c` through the pages: the secret and the 10 recovery codes.
async fn enrol(server: &TestServer, c: &CertClient) -> (Vec<u8>, Vec<String>) {
    let page = c.get("/me/2fa").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/me/2fa/enrol");
    let shown = c
        .post_form("/me/2fa/enrol", &format!("csrf={token}"), false)
        .await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let secret = secret_bytes(&secret_b32(&shown.body));
    let now = server.service.clock.now();
    let token = csrf_for(&shown.body, "/me/2fa/confirm");
    let done = c
        .post_form(
            "/me/2fa/confirm",
            &format!("csrf={token}&code={}", right_code(&secret, now)),
            false,
        )
        .await;
    assert_eq!(done.status, 200, "{}", done.body);
    let codes = codes_of(&done.body);
    assert_eq!(codes.len(), 10, "{}", done.body);
    (secret, codes)
}

/// Moves the fixed clock one TOTP step on, so a fresh code is not a replay.
fn next_step(server: &TestServer) {
    server.clock.advance(Duration::seconds(30));
}

/// `POST /v1/me/2fa/renew/confirm` with `code`.
async fn confirm_json(c: &CertClient, code: &str) -> Answer {
    c.post_json("/v1/me/2fa/renew/confirm", json!({ "code": code }))
        .await
}

/// B-031, B-046: the new secret, its URI and the new recovery codes are in the one response
/// that shows them and nowhere else: not in any log line, not in a later answer; the response is
/// `no-store`; what the account layer hands over is zeroized and redacted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn secrets_zeroized_and_not_logged() {
    let logs = captured_logs();
    let kms = FakeTransit::start().await;
    let server = server(&kms).await;
    let c = server.client(Some("s1"));
    sign_up(&c, "renew-logs").await;
    let (_, old_codes) = enrol(&server, &c).await;

    next_step(&server);
    let begun = c.post_json("/v1/me/2fa/renew", json!({})).await;
    assert_eq!(begun.status, 200, "{}", begun.body);
    assert_eq!(begun.cache_control.as_deref(), Some("no-store"));
    let b = begun.json();
    let uri = b["totp_uri"].as_str().expect("totp_uri").to_owned();
    assert!(uri.starts_with("otpauth://totp/"), "{uri}");
    let b32 = secret_of_uri(&uri);
    let codes: Vec<String> = b["recovery_codes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|v| v.as_str().expect("code").to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    let code = right_code(&secret_bytes(&b32), server.service.clock.now());
    let done = confirm_json(&c, &code).await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert_eq!(done.cache_control.as_deref(), Some("no-store"));
    assert_eq!(done.json()["generation"], 2);
    for secret in [&b32, &uri] {
        assert!(!done.body.contains(secret.as_str()), "shown once only");
    }
    let state = c.get("/me/2fa").await;
    assert!(!state.body.contains(&b32));

    // What the account layer returns is redacted in its Debug form.
    let now = server.service.clock.now();
    let who = sigillr_account::LoggedIn {
        user_id: UserId::from_registry("renew-logs").unwrap(),
        key_fingerprint: sigillr_model::Fingerprint::of_spki(b"any"),
        cert_der_sha256: [0; 32],
        cert_not_after: now + Duration::days(1),
        proofing: sigillr_model::Proofing::SelfAsserted,
        auth_time: now,
        notices: Vec::new(),
    };
    next_step(&server);
    let f = sigillr_account::renewal::begin_renewal(&server.service.account, &who)
        .await
        .expect("begin");
    let dbg = format!("{f:?}");
    assert!(!dbg.contains(&secret_of_uri(&f.totp_uri)), "{dbg}");
    assert!(!dbg.contains(&f.recovery_codes[0]), "{dbg}");
    let more = [secret_of_uri(&f.totp_uri), f.recovery_codes[0].clone()];

    let text = String::from_utf8(logs.lock().unwrap().clone()).expect("utf-8 logs");
    assert!(
        text.contains("second factor renewed"),
        "the renewal is logged"
    );
    // (The 6-digit code is left out: six digits can occur in any log line by chance.)
    let mut secrets: Vec<String> = vec![b32.clone(), uri.clone()];
    secrets.extend(codes.iter().cloned());
    secrets.extend(codes.iter().map(|c| c.replace('-', "")));
    secrets.extend(old_codes.iter().cloned());
    secrets.extend(more);
    for s in &secrets {
        assert!(!text.contains(s.as_str()), "a secret was logged: {s}");
    }
}

/// Whether `code` proves `user`'s second factor now (counted under the recovery counter, whose
/// daily limit leaves room for the refused codes these tests try).
async fn proves(server: &TestServer, user: &UserId, code: &str) -> bool {
    sigillr_account::prove_second_factor(
        &server.service.account,
        user,
        sigillr_account::second_factor::AttemptScope::Recovery,
        sigillr_account::FactorInput::Code(code),
    )
    .await
    .is_ok()
}

#[cfg(unix)] // used only by the Unix-only renewal test
/// The one `ops/<seq>.yaml` among `changed`.
fn op_file_of(changed: &[String]) -> String {
    let ops: Vec<&String> = changed
        .iter()
        .filter(|p| p.contains("/ops/") && p.ends_with(".yaml"))
        .collect();
    assert_eq!(ops.len(), 1, "{changed:?}");
    ops[0].clone()
}

#[cfg(unix)] // used only by the Unix-only renewal test
/// The registry's head commit object, as text.
fn head_commit(server: &TestServer) -> String {
    let out = run_tool(
        std::process::Command::new("git")
            .arg("-C")
            .arg(server.repo())
            .args(["cat-file", "commit", &server.head().to_string()]),
        TOOL_TIMEOUT,
    )
    .expect("git cat-file");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Makes the registry's ref directory read-only (or writable again): commits fail while it is.
#[cfg(unix)]
fn registry_writable(server: &TestServer, writable: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = if writable { 0o755 } else { 0o555 };
    std::fs::set_permissions(
        server.repo().join("refs/heads"),
        std::fs::Permissions::from_mode(mode),
    )
    .expect("chmod");
}

#[cfg(unix)] // used only by the Unix-only renewal test
/// Begins and confirms a renewal through the pages: the new secret, the new codes, and the
/// confirmation page.
async fn renew_by_pages(server: &TestServer, c: &CertClient) -> (Vec<u8>, Vec<String>, Answer) {
    let state = c.get("/me/2fa").await;
    assert_eq!(state.status, 200, "{}", state.body);
    assert!(
        state.body.contains("Replace my second factor"),
        "{}",
        state.body
    );
    let token = csrf_for(&state.body, "/me/2fa/renew");
    let shown = c
        .post_form("/me/2fa/renew", &format!("csrf={token}"), false)
        .await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    assert_eq!(shown.cache_control.as_deref(), Some("no-store"));
    assert!(shown.body.contains("<svg"), "an inline QR code");
    let uri_at = shown.body.find("otpauth://totp/").expect("otpauth text");
    let uri: String = shown.body[uri_at..]
        .split('<')
        .next()
        .expect("uri")
        .replace("&amp;", "&");
    let secret = secret_bytes(&secret_of_uri(&uri));
    let codes = codes_of(&shown.body);
    assert_eq!(codes.len(), 10, "{}", shown.body);
    // A wrong code asks again, without the factors.
    let now = server.service.clock.now();
    let token = csrf_for(&shown.body, "/me/2fa/renew/confirm");
    let wrong = c
        .post_form(
            "/me/2fa/renew/confirm",
            &format!("csrf={token}&code={}", wrong_code(&secret, now)),
            false,
        )
        .await;
    assert_eq!(wrong.status, 422, "{}", wrong.body);
    assert!(!wrong.body.contains("<svg"));
    assert!(!wrong.body.contains(codes[0].as_str()));
    let token = csrf_for(&wrong.body, "/me/2fa/renew/confirm");
    let done = c
        .post_form(
            "/me/2fa/renew/confirm",
            &format!("csrf={token}&code={}", right_code(&secret, now)),
            false,
        )
        .await;
    assert_eq!(done.status, 200, "{}", done.body);
    assert!(
        !done.body.contains(codes[0].as_str()),
        "nothing secret again"
    );
    (secret, codes, done)
}

/// R-1: logged in with a bound, valid certificate, begin and confirm; the old TOTP code and every
/// old recovery code are refused, the new ones work; the registry has one new service-signed
/// commit with `op: renew-2fa` and the new generation, and nothing secret. With the registry
/// down the swap stands and the operation is committed once it is back.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn renewal_replaces_factors_and_commits_op() {
    let kms = FakeTransit::start().await;
    let server = server(&kms).await;
    let c = server.client(Some("s1"));
    let user = sign_up(&c, "renew-1").await;
    let (old_secret, old_codes) = enrol(&server, &c).await;
    next_step(&server);
    let before = server.head();

    let (secret, codes, done) = renew_by_pages(&server, &c).await;
    assert!(done.body.contains("generation 2"), "{}", done.body);
    assert!(done.body.contains("recorded publicly"), "{}", done.body);

    // One new commit, service-signed, holding only the op.
    let head = server.head();
    assert_ne!(head, before);
    let commit = head_commit(&server);
    assert!(commit.contains("gpgsig "), "service-signed: {commit}");
    assert!(
        commit.contains(&format!("parent {before}")),
        "one commit: {commit}"
    );
    // The op file and its service signature, nothing else.
    let changed = server.changed_by_head();
    assert_eq!(changed.len(), 2, "{changed:?}");
    let op_file = op_file_of(&changed);
    assert!(changed.contains(&format!("{op_file}.sig")), "{changed:?}");
    let op = String::from_utf8(server.read(&op_file).expect("op file")).unwrap();
    assert!(op.contains("op: renew-2fa"), "{op}");
    assert!(op.contains("generation: 2"), "{op}");
    assert!(op.contains("by: user"), "{op}");
    let b32 = data_encoding::BASE32_NOPAD.encode(&secret);
    for s in std::iter::once(b32.as_str()).chain(codes.iter().map(String::as_str)) {
        assert!(!op.contains(s), "secret in the op: {op}");
    }
    for blob in server.history_blobs() {
        let text = String::from_utf8_lossy(&blob);
        assert!(!text.contains(&b32), "the new secret is in the history");
    }

    // The old factors are refused, the new ones work.
    next_step(&server);
    let now = server.service.clock.now();
    assert!(!proves(&server, &user, &right_code(&old_secret, now)).await);
    for old in &old_codes {
        assert!(!proves(&server, &user, old).await, "old code {old}");
    }
    assert!(proves(&server, &user, &right_code(&secret, now)).await);
    assert!(proves(&server, &user, &codes[3]).await);
    let state = c.get("/me/2fa").await;
    assert!(state.body.contains("Generation 2"), "{}", state.body);
    assert!(state.body.contains("last replaced on"), "{}", state.body);

    // The registry down: the swap stands, the op waits in the outbox.
    next_step(&server);
    let before = server.head();
    registry_writable(&server, false);
    let (secret3, _, done) = renew_by_pages(&server, &c).await;
    registry_writable(&server, true);
    assert!(done.body.contains("generation 3"), "{}", done.body);
    assert!(done.body.contains("shortly"), "{}", done.body);
    assert_eq!(server.head(), before, "nothing committed while down");
    next_step(&server);
    let now = server.service.clock.now();
    assert!(proves(&server, &user, &right_code(&secret3, now)).await);
    assert!(!proves(&server, &user, &right_code(&secret, now)).await);
    // Back up: the outbox job commits it.
    let mut jobs = sigillr_account::Scheduler::new(
        server.service.private.clone(),
        std::sync::Arc::clone(&server.service.clock),
    );
    jobs.add(sigillr_account::renewal::outbox_job(std::sync::Arc::clone(
        &server.service.account,
    )));
    jobs.run_once(sigillr_account::renewal::OUTBOX_JOB)
        .await
        .expect("outbox job");
    assert_ne!(server.head(), before);
    let op_file = op_file_of(&server.changed_by_head());
    let op = String::from_utf8(server.read(&op_file).expect("op file")).unwrap();
    assert!(op.contains("op: renew-2fa"), "{op}");
    assert!(op.contains("generation: 3"), "{op}");
}

/// R-2: a request that holds only the second factor (a valid TOTP code, or a recovery code)
/// and no certificate session cannot renew it: `403` at the page and the JSON route, the factors
/// and the repository unchanged.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn one_factor_cannot_replace_both() {
    let kms = FakeTransit::start().await;
    let server = server(&kms).await;
    let c = server.client(Some("s1"));
    let user = sign_up(&c, "renew-2").await;
    let (secret, codes) = enrol(&server, &c).await;
    next_step(&server);
    let head = server.head();
    let anonymous = server.client(None);
    let now = server.service.clock.now();
    for code in [right_code(&secret, now), codes[0].clone()] {
        let page = anonymous
            .post_form(
                "/me/2fa/renew",
                &format!("user_id=renew-2&code={code}"),
                false,
            )
            .await;
        assert_eq!(page.status, 403, "{}", page.body);
        let api = anonymous
            .post_json(
                "/v1/me/2fa/renew",
                json!({ "user_id": "renew-2", "code": code }),
            )
            .await;
        assert_eq!(api.status, 403, "{}", api.body);
        let confirm = anonymous
            .post_json(
                "/v1/me/2fa/renew/confirm",
                json!({ "user_id": "renew-2", "code": code }),
            )
            .await;
        assert_eq!(confirm.status, 403, "{}", confirm.body);
    }
    assert_eq!(server.head(), head, "nothing committed");
    let s = sigillr_account::second_factor::status(&server.service.account, &user)
        .await
        .expect("status");
    assert_eq!(s.generation, 1);
    assert_eq!(s.codes_left, 10);
    assert!(proves(&server, &user, &right_code(&secret, now)).await);
    assert!(proves(&server, &user, &codes[1]).await);
}

/// How many failures the recovery counter of `user` holds now (read by recording one more and
/// clearing it again).
async fn recovery_failures(server: &TestServer, user: &UserId) -> u32 {
    let sf = server.service.private.second_factor();
    let subject = sigillr_account::second_factor::AttemptScope::Recovery.subject(user);
    let limits = sigillr_private::AttemptLimits {
        max_failures: 1000,
        window: Duration::days(1),
        lockout: Duration::days(1),
    };
    let st = sf
        .record_failure(&subject, user, limits, server.service.clock.now())
        .await
        .expect("record");
    sf.clear_attempts(&subject).await.expect("clear");
    st.failures - 1
}

/// R-3: a request that holds only a certificate cannot replace the certificate. A valid, bound
/// certificate session with no second factor is refused `SecondFactorRequired` by
/// `recovery::request` before anything is looked at; the recovery form with a new certificate
/// and no code answers `403`. No key is bound, no operation committed, no attempt counted.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn one_factor_cannot_replace_both_certificate_only() {
    let kms = FakeTransit::start().await;
    let server = server(&kms).await;
    let c = server.client(Some("s1"));
    let user = sign_up(&c, "renew-3").await;
    let (secret, _) = enrol(&server, &c).await;
    next_step(&server);
    let head = server.head();

    // The bound, valid certificate itself, with no second factor.
    let cert =
        sigillr_pki::cert::parse_client_cert(&support::TestCa::presented("s1")).expect("s1 parses");
    let refused = sigillr_account::recovery::request(
        &server.service.account,
        sigillr_account::CheckedCert { cert, issuer: None },
        sigillr_account::RecoveryRequest {
            user_id: "renew-3".to_owned(),
            factor: None,
            notice: None,
            session: String::new(),
        },
    )
    .await;
    assert!(
        matches!(
            refused,
            Err(sigillr_account::RecoveryError::SecondFactorRequired)
        ),
        "{refused:?}"
    );

    // The recovery form, from a new certificate, with no code.
    let s2 = server.client(Some("s2"));
    let page = s2.get("/recover").await;
    assert_eq!(page.status, 200, "{}", page.body);
    for code in ["", "%20%20"] {
        let token = csrf_for(&s2.get("/recover").await.body, "/recover");
        let res = s2
            .post_form(
                "/recover",
                &format!("csrf={token}&user_id=renew-3&factor=totp&code={code}"),
                false,
            )
            .await;
        assert_eq!(res.status, 403, "{}", res.body);
        assert!(
            res.body.contains("needs your second factor"),
            "{}",
            res.body
        );
    }

    assert_eq!(server.head(), head, "no operation committed");
    assert_eq!(
        server.owner_of(&support::TestCa::fingerprint("s2")),
        None,
        "no key bound"
    );
    assert_eq!(
        recovery_failures(&server, &user).await,
        0,
        "no attempt counted"
    );
    // The second factor is untouched and still proves.
    let now = server.service.clock.now();
    assert!(proves(&server, &user, &right_code(&secret, now)).await);
}

//! FEAT-032: TOTP and recovery codes over the real listener, with the fake Transit server as the
//! KMS and a fixed clock. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::json;
use sigillr_account::totp::{hotp, matching_step, step};
use sigillr_model::{Clock as _, UserId};
use support::client::{Answer, CertClient, csrf_for};
use support::transit::FakeTransit;
use support::{Options, TestServer};
use time::{Duration, OffsetDateTime};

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

async fn server_with(kms: &FakeTransit, extra: &[(&'static str, String)]) -> TestServer {
    let mut env = transit_env(kms);
    env.extend(extra.iter().cloned());
    TestServer::start_with_env(Options::default(), &env).await
}

/// Signs `identity`'s certificate up as `user_id`.
async fn sign_up(c: &CertClient, user_id: &str) -> UserId {
    let res = c
        .post_json("/signup", support::with_ack(json!({ "user_id": user_id })))
        .await;
    assert_eq!(res.status, 201, "{}", res.body);
    UserId::from_registry(user_id).expect("user id")
}

/// `POST /me/2fa/enrol` with the token from `/me/2fa`.
async fn enrol(c: &CertClient) -> Answer {
    let page = c.get("/me/2fa").await;
    assert_eq!(page.status, 200, "{}", page.body);
    let token = csrf_for(&page.body, "/me/2fa/enrol");
    c.post_form("/me/2fa/enrol", &format!("csrf={token}"), false)
        .await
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

fn secret_bytes(b32: &str) -> Vec<u8> {
    data_encoding::BASE32_NOPAD
        .decode(b32.as_bytes())
        .expect("base32")
}

/// The code an authenticator shows at `now`.
fn right_code(secret: &[u8], now: OffsetDateTime) -> String {
    format!("{:06}", hotp(secret, step(now)))
}

/// A well-formed code that matches no step around `now`.
fn wrong_code(secret: &[u8], now: OffsetDateTime) -> String {
    (0u32..)
        .map(|n| format!("{n:06}"))
        .find(|c| matching_step(secret, c, now).is_none())
        .expect("a wrong code")
}

/// `POST /me/2fa/confirm` with `code` and the confirm token from `page`.
async fn confirm(c: &CertClient, page: &str, code: &str) -> Answer {
    let token = csrf_for(page, "/me/2fa/confirm");
    c.post_form(
        "/me/2fa/confirm",
        &format!("csrf={token}&code={code}"),
        false,
    )
    .await
}

/// The recovery codes on the codes page.
fn codes_of(html: &str) -> Vec<String> {
    html.split("<code class=\"font-mono\">")
        .skip(1)
        .map(|s| s.split('<').next().expect("code").to_owned())
        .collect()
}

/// R-1: the QR code and the secret are shown once, the codes once; afterwards only their count.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn enrolment_shows_qr_and_codes_once() {
    let kms = FakeTransit::start().await;
    let server = server_with(&kms, &[]).await;
    let s1 = server.client(Some("s1"));
    sign_up(&s1, "alice-1").await;

    let shown = enrol(&s1).await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    assert_eq!(shown.cache_control.as_deref(), Some("no-store"));
    assert!(shown.body.contains("<svg"), "an inline QR code");
    let b32 = secret_b32(&shown.body);
    let secret = secret_bytes(&b32);
    assert_eq!(secret.len(), 20, "a 160-bit secret");

    let now = server.service.clock.now();
    let done = confirm(&s1, &shown.body, &right_code(&secret, now)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let codes = codes_of(&done.body);
    assert_eq!(codes.len(), 10, "{}", done.body);

    let state = s1.get("/me/2fa").await;
    assert_eq!(state.status, 200);
    assert!(!state.body.contains(&b32), "the secret is not shown again");
    for c in &codes {
        assert!(
            !state.body.contains(c.as_str()),
            "a code is not shown again"
        );
        assert!(!state.body.contains(&c.replace('-', "")));
    }
    assert!(
        state.body.contains("10 recovery codes left"),
        "{}",
        state.body
    );
    assert!(!state.body.contains("<svg"));

    let again = s1
        .post_form(
            "/me/2fa/enrol",
            &format!("csrf={}", server.csrf_token("s1", "2fa_enrol")),
            false,
        )
        .await;
    assert_eq!(again.status, 409, "{}", again.body);
    let reconfirm = s1
        .post_form(
            "/me/2fa/confirm",
            &format!(
                "csrf={}&code={}",
                server.csrf_token("s1", "2fa_confirm"),
                right_code(&secret, now)
            ),
            false,
        )
        .await;
    assert_eq!(reconfirm.status, 409, "{}", reconfirm.body);
    assert!(!reconfirm.body.contains(codes[0].as_str()));
}

/// R-2: the secret is sealed by the KMS in the private store, and nothing reaches git; without a
/// KMS, enrolment is refused and nothing is written.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn totp_secret_encrypted_outside_git() {
    let kms = FakeTransit::start().await;
    let server = server_with(&kms, &[]).await;
    let s1 = server.client(Some("s1"));
    let user = sign_up(&s1, "alice-1").await;

    let shown = enrol(&s1).await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let b32 = secret_b32(&shown.body);
    let secret = secret_bytes(&b32);
    let now = server.service.clock.now();
    let done = confirm(&s1, &shown.body, &right_code(&secret, now)).await;
    assert_eq!(done.status, 200, "{}", done.body);
    let codes = codes_of(&done.body);
    assert_eq!(codes.len(), 10);

    let live = server
        .service
        .private
        .second_factor()
        .live(&user)
        .await
        .expect("store")
        .expect("enrolled");
    let ct = &live.secret.ct;
    assert!(ct.starts_with(b"vault:v"), "sealed by Transit");
    assert!(!ct.windows(secret.len()).any(|w| w == secret.as_slice()));
    assert!(!ct.windows(b32.len()).any(|w| w == b32.as_bytes()));
    assert!(
        live.secret.key_id.starts_with("transit-v1:"),
        "{}",
        live.secret.key_id
    );

    let blobs = server.history_blobs();
    assert!(!blobs.is_empty());
    let mut needles: Vec<Vec<u8>> = vec![secret.clone(), b32.clone().into_bytes()];
    for c in &codes {
        needles.push(c.clone().into_bytes());
        needles.push(c.replace('-', "").into_bytes());
    }
    for blob in &blobs {
        for n in &needles {
            assert!(
                !blob.windows(n.len()).any(|w| w == n.as_slice()),
                "a secret or code reached the registry"
            );
        }
    }

    // Without a KMS: 503, and no row.
    drop(server);
    let local = TestServer::start().await;
    let s2 = local.client(Some("s2"));
    let user2 = sign_up(&s2, "bob-1").await;
    let refused = enrol(&s2).await;
    assert_eq!(refused.status, 503, "{}", refused.body);
    assert!(
        refused
            .body
            .contains("two-factor is not available on this instance"),
        "{}",
        refused.body
    );
    let store = local.service.private.second_factor();
    let now = local.service.clock.now();
    assert!(
        store
            .pending_enrolment(&user2, now)
            .await
            .expect("store")
            .is_none()
    );
    assert!(store.live(&user2).await.expect("store").is_none());
}

/// R-3: five wrong codes lock (the fifth answers the lock), a locked check is refused even with
/// the right code, the lock ends after 15 minutes, and a failure after the window starts a new one.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_attempts_rate_limited_and_locked() {
    let kms = FakeTransit::start().await;
    // The pending enrolment must outlive the 15-minute lock for the retry to use it.
    let server = server_with(&kms, &[("SIGILLR_2FA_ENROL_TTL", "40m".to_owned())]).await;
    let clock = &server.clock;

    let s1 = server.client(Some("s1"));
    sign_up(&s1, "alice-1").await;
    let shown = enrol(&s1).await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let secret = secret_bytes(&secret_b32(&shown.body));
    let t0 = clock.now();
    let wrong = wrong_code(&secret, t0);

    // A code not of a code's shape does not count.
    let malformed = confirm(&s1, &shown.body, "12ab").await;
    assert_eq!(malformed.status, 422, "{}", malformed.body);

    let mut page = shown.body.clone();
    for n in 1..=4 {
        let res = confirm(&s1, &page, &wrong).await;
        assert_eq!(res.status, 422, "failure {n}: {}", res.body);
        assert_eq!(
            secret_bytes(&secret_b32(&res.body)),
            secret,
            "the same pending secret"
        );
        page = res.body;
    }
    let fifth = confirm(&s1, &page, &wrong).await;
    assert_eq!(fifth.status, 429, "the fifth failure locks: {}", fifth.body);

    let sixth = confirm(&s1, &page, &right_code(&secret, t0)).await;
    assert_eq!(
        sixth.status, 429,
        "locked, even with the right code: {}",
        sixth.body
    );
    let retry: i64 = sixth
        .retry_after
        .as_deref()
        .expect("Retry-After")
        .parse()
        .expect("seconds");
    assert!((890..=900).contains(&retry), "Retry-After {retry}");

    clock.advance(Duration::minutes(15) + Duration::seconds(1));
    let now = clock.now();
    let after = confirm(&s1, &page, &right_code(&secret, now)).await;
    assert_eq!(after.status, 200, "accepted after the lock: {}", after.body);
    assert_eq!(codes_of(&after.body).len(), 10);

    // A new window: one failure, then 16 minutes later four more do not lock; a fifth does.
    let s2 = server.client(Some("s2"));
    sign_up(&s2, "bob-1").await;
    let shown = enrol(&s2).await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    let secret = secret_bytes(&secret_b32(&shown.body));
    let first = confirm(&s2, &shown.body, &wrong_code(&secret, clock.now())).await;
    assert_eq!(first.status, 422, "{}", first.body);
    clock.advance(Duration::minutes(16));
    let wrong = wrong_code(&secret, clock.now());
    let mut page = first.body;
    for n in 1..=4 {
        let res = confirm(&s2, &page, &wrong).await;
        assert_eq!(res.status, 422, "new window, failure {n}: {}", res.body);
        page = res.body;
    }
    let res = confirm(&s2, &page, &wrong).await;
    assert_eq!(
        res.status, 429,
        "the fifth in the new window locks: {}",
        res.body
    );
}

/// The `second_factor_enrolment` rows that name `user`.
fn enrolment_rows(server: &TestServer, user: &str) -> Vec<String> {
    server
        .db()
        .rows_containing(user)
        .into_iter()
        .filter(|r| r.contains("second_factor_enrolment:"))
        .collect()
}

/// MNT-006 R-7: the daily purge deletes second-factor enrolments that expired before they were
/// confirmed, and keeps one still within its set-up lifetime.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn purge_deletes_expired_enrolments() {
    let kms = FakeTransit::start().await;
    let server = server_with(&kms, &[]).await;
    let s1 = server.client(Some("s1"));
    sign_up(&s1, "purge-old").await;
    let shown = enrol(&s1).await;
    assert_eq!(shown.status, 200, "{}", shown.body);
    assert_eq!(enrolment_rows(&server, "purge-old").len(), 1, "pending");

    // Past the 10-minute set-up lifetime of the first, a second person starts one.
    server.clock.advance(Duration::minutes(11));
    let s2 = server.client(Some("s2"));
    sign_up(&s2, "purge-new").await;
    let shown = enrol(&s2).await;
    assert_eq!(shown.status, 200, "{}", shown.body);

    server
        .service
        .private
        .purge(server.service.clock.now())
        .await
        .expect("purge runs");
    assert_eq!(
        enrolment_rows(&server, "purge-old"),
        Vec::<String>::new(),
        "the expired enrolment is deleted"
    );
    assert_eq!(
        enrolment_rows(&server, "purge-new").len(),
        1,
        "the unexpired one stays"
    );
}

//! FEAT-032 T2: the Transit sealer against the fake Transit server (R-2's sealing half; the
//! end-to-end `totp_secret_encrypted_outside_git` needs the enrolment pages, T5/T6).

mod support;

use base64::Engine as _;
use sigillr_pki::{SealError, SealPurpose, Sealer, SealerKind, TRANSIT_SCHEME};
use std::sync::{Arc, Mutex, OnceLock};
use support::transit::FakeTransit;
use support::{Options, TestServer};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[tokio::test]
async fn transit_sealer_round_trips_through_the_fake_kms() {
    let kms = FakeTransit::start().await;
    let sealer = kms.sealer();
    assert_eq!(sealer.kind(), SealerKind::Kms);
    let secret = [0x5au8; 20];
    let sealed = sealer
        .seal(SealPurpose::TotpSecret, b"u_alice", &secret)
        .await
        .unwrap();
    assert_eq!(sealed.scheme, TRANSIT_SCHEME);
    let text = String::from_utf8(sealed.bytes.clone()).unwrap();
    assert!(text.starts_with("vault:v"), "{text}");
    assert!(!sealed.bytes.windows(secret.len()).any(|w| w == secret));
    assert!(!text.contains(&B64.encode(secret)));

    let opened = sealer
        .open(SealPurpose::TotpSecret, b"u_alice", &sealed)
        .await
        .unwrap();
    assert_eq!(&opened[..], &secret[..]);

    // The context is exactly b64("TotpSecret\0" || user_id), on the configured mount and key.
    let seen = kms.seen();
    assert_eq!(seen.len(), 2);
    for s in &seen {
        assert_eq!(s.key_ref, "transit/sigillr-totp");
        assert_eq!(
            s.context.as_deref(),
            Some(B64.encode(b"TotpSecret\0u_alice").as_str())
        );
    }
}

#[tokio::test]
async fn transit_sealer_binds_the_user_and_purpose() {
    let kms = FakeTransit::start().await;
    let sealer = kms.sealer();
    let sealed = sealer
        .seal(SealPurpose::TotpSecret, b"u_alice", b"0123456789abcdefghij")
        .await
        .unwrap();
    assert_eq!(
        sealer
            .open(SealPurpose::TotpSecret, b"u_bob", &sealed)
            .await,
        Err(SealError::Open)
    );
    assert_eq!(
        sealer
            .open(SealPurpose::SigningKey, b"u_alice", &sealed)
            .await,
        Err(SealError::Open)
    );
}

#[tokio::test]
async fn transit_sealer_rereads_the_token_file() {
    let kms = FakeTransit::start().await;
    let sealer = kms.sealer();
    sealer
        .seal(SealPurpose::TotpSecret, b"u", b"x")
        .await
        .unwrap();

    kms.set_token("test-token-2");
    assert_eq!(
        sealer.seal(SealPurpose::TotpSecret, b"u", b"x").await,
        Err(SealError::Unavailable)
    );
    // The platform agent writes a new token; a later modification time makes the sealer re-read it.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(&kms.token_file, "test-token-2\n").unwrap();
    let f = std::fs::File::options()
        .write(true)
        .open(&kms.token_file)
        .unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    sealer
        .seal(SealPurpose::TotpSecret, b"u", b"x")
        .await
        .unwrap();
}

#[tokio::test]
async fn transit_sealer_unavailable_when_the_kms_is_down() {
    let kms = FakeTransit::start().await;
    let sealer = kms.sealer();
    let sealed = sealer
        .seal(SealPurpose::TotpSecret, b"u", b"x")
        .await
        .unwrap();
    kms.set_down(true);
    assert_eq!(
        sealer.seal(SealPurpose::TotpSecret, b"u", b"x").await,
        Err(SealError::Unavailable)
    );
    assert_eq!(
        sealer.open(SealPurpose::TotpSecret, b"u", &sealed).await,
        Err(SealError::Unavailable)
    );
}

#[tokio::test]
async fn transit_sealer_refuses_an_unknown_server_certificate() {
    let kms = FakeTransit::start().await;
    let mut cfg = kms.config();
    cfg.ca_file = Some(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/all/fixtures/pki/ca_unknown.cert.pem"),
    );
    let sealer = sigillr_pki::TransitSealer::new(cfg).unwrap();
    assert_eq!(
        sealer.seal(SealPurpose::TotpSecret, b"u", b"x").await,
        Err(SealError::Unavailable)
    );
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

fn log_text(logs: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&logs.lock().unwrap()).into_owned()
}

const UNAVAILABLE: &str = "two-factor, recovery codes and passkeys are unavailable: no Transit engine (set SIGILLR_TRANSIT_ADDR)";
const AVAILABLE: &str =
    "two-factor available: TOTP secrets and passkeys are sealed by the Transit engine";

/// DEF-027 R-3: a start without `SIGILLR_TRANSIT_ADDR` says once, at WARN, that two-factor is
/// unavailable and names the setting; a start against a Transit engine says at INFO that it is
/// available, with the engine's host and never its token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn start_says_whether_two_factor_is_available() {
    let logs = captured_logs();

    let plain = TestServer::start_with_env::<String>(Options::default(), &[]).await;
    let text = log_text(&logs);
    let lines: Vec<&str> = text.lines().filter(|l| l.contains(UNAVAILABLE)).collect();
    assert_eq!(lines.len(), 1, "one unavailable line per start:\n{text}");
    assert!(lines[0].contains("WARN"), "{}", lines[0]);
    assert!(!text.contains(AVAILABLE), "{text}");
    drop(plain);

    let kms = FakeTransit::start().await;
    let token = std::fs::read_to_string(&kms.token_file).unwrap();
    let env = vec![
        ("SIGILLR_TRANSIT_ADDR", kms.addr.to_string()),
        (
            "SIGILLR_TRANSIT_TOKEN_FILE",
            kms.token_file.to_str().expect("utf-8").to_owned(),
        ),
        (
            "SIGILLR_TRANSIT_CA_FILE",
            kms.ca_file.to_str().expect("utf-8").to_owned(),
        ),
    ];
    let _with = TestServer::start_with_env(Options::default(), &env).await;
    let text = log_text(&logs);
    let lines: Vec<&str> = text.lines().filter(|l| l.contains(AVAILABLE)).collect();
    assert_eq!(lines.len(), 1, "one available line:\n{text}");
    assert!(lines[0].contains("INFO"), "{}", lines[0]);
    let host = kms.addr.host_str().unwrap();
    assert!(lines[0].contains(&format!("host={host}")), "{}", lines[0]);
    assert!(!text.contains(token.trim()), "the token was logged");
    assert_eq!(
        text.lines().filter(|l| l.contains(UNAVAILABLE)).count(),
        1,
        "the Transit start logged the unavailable line too"
    );
}

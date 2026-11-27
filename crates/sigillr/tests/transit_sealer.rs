//! FEAT-032 T2: the Transit sealer against the fake Transit server (R-2's sealing half; the
//! end-to-end `totp_secret_encrypted_outside_git` needs the enrolment pages, T5/T6).

mod support;

use base64::Engine as _;
use sigillr_pki::{SealError, SealPurpose, Sealer, SealerKind, TRANSIT_SCHEME};
use support::transit::FakeTransit;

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
            .join("tests/fixtures/pki/ca_unknown.cert.pem"),
    );
    let sealer = sigillr_pki::TransitSealer::new(cfg).unwrap();
    assert_eq!(
        sealer.seal(SealPurpose::TotpSecret, b"u", b"x").await,
        Err(SealError::Unavailable)
    );
}

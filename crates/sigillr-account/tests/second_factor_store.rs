//! FEAT-032 T4: the second-factor service over the PostgreSQL private store (the `CodeStore` and
//! `AttemptStore` implementations of `PrivateStore`). Needs PostgreSQL (`make test-pg`).

use std::sync::Arc;

use async_trait::async_trait;
use secrecy::SecretString;
use sigillr_account::second_factor::{
    AttemptScope, FactorError, RecoveryHashParams, SecondFactor, SecondFactorConfig,
};
use sigillr_model::{FixedClock, MemoryAuditSink, UserId};
use sigillr_pki::{LocalSealer, SealError, SealPurpose, Sealed, Sealer, SealerKind};
use sigillr_private::{PrivateConfig, PrivateStore};
use sigillr_testkit::pg::TestDb;
use time::{Duration, OffsetDateTime};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// A local sealer reporting itself as a KMS, standing in for Transit.
struct TestKms(LocalSealer);

#[async_trait]
impl Sealer for TestKms {
    fn kind(&self) -> SealerKind {
        SealerKind::Kms
    }
    async fn seal(&self, p: SealPurpose, c: &[u8], pt: &[u8]) -> Result<Sealed, SealError> {
        self.0.seal(p, c, pt).await
    }
    async fn open(
        &self,
        p: SealPurpose,
        c: &[u8],
        s: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.0.open(p, c, s).await
    }
}

fn code_for(b32: &str, now: OffsetDateTime) -> String {
    let secret = data_encoding::BASE32_NOPAD.decode(b32.as_bytes()).unwrap();
    format!(
        "{:06}",
        sigillr_account::totp::hotp(&secret, sigillr_account::totp::step(now))
    )
}

#[tokio::test]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn second_factor_service_over_the_private_store() {
    let db = TestDb::new();
    let store = PrivateStore::connect(PrivateConfig::new(
        SecretString::from(db.url().to_owned()),
        db.tls(),
    ))
    .await
    .unwrap();
    store.migrate().await.unwrap();
    let sealer =
        TestKms(LocalSealer::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap());
    let cfg = SecondFactorConfig {
        hash: RecoveryHashParams {
            m_kib: 64,
            t: 1,
            p: 1,
        },
        ..SecondFactorConfig::default()
    };
    let t0 = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
    let clock = FixedClock::new(t0);
    let audit = MemoryAuditSink::new();
    let slow = Arc::new(Semaphore::new(2));
    let passkey_cfg = sigillr_account::passkey::PasskeyConfig::default();
    let sf = SecondFactor {
        sealer: &sealer,
        codes: &store,
        attempts: &store,
        cfg: &cfg,
        clock: clock.as_ref(),
        audit: &audit,
        slow_hash: &slow,
        passkeys: &store,
        checker: &passkey_cfg,
    };
    let u = UserId::from_registry("alice").unwrap();

    let e = sf.begin_enrolment(&u).await.unwrap();
    let codes = sf
        .confirm_enrolment(&u, &code_for(&e.secret_b32, t0))
        .await
        .unwrap();
    assert_eq!(codes.len(), 10);
    assert!(matches!(
        sf.begin_enrolment(&u).await,
        Err(FactorError::AlreadyEnrolled)
    ));
    let st = sf.status(&u).await.unwrap();
    assert_eq!(
        (st.enrolled_at, st.generation, st.codes_left),
        (Some(t0), 1, 10)
    );

    // Replay of the confirm's step is refused; the next step is accepted once.
    assert!(matches!(
        sf.verify_totp(&u, AttemptScope::Signed, &code_for(&e.secret_b32, t0))
            .await,
        Err(FactorError::WrongCode)
    ));
    clock.advance(Duration::seconds(30));
    let now = t0 + Duration::seconds(30);
    sf.verify_totp(&u, AttemptScope::Signed, &code_for(&e.secret_b32, now))
        .await
        .unwrap();

    // A recovery code once; released, once more.
    let used = sf
        .verify_recovery_code(&u, AttemptScope::Signed, &codes[7])
        .await
        .unwrap();
    assert_eq!(sf.status(&u).await.unwrap().codes_left, 9);
    assert!(matches!(
        sf.verify_recovery_code(&u, AttemptScope::Signed, &codes[7])
            .await,
        Err(FactorError::WrongCode)
    ));
    sf.release_recovery_code(used).await.unwrap();
    sf.verify_recovery_code(&u, AttemptScope::Signed, &codes[7])
        .await
        .unwrap();

    // Five failures lock both kinds of check.
    for _ in 0..5 {
        let _ = sf.verify_totp(&u, AttemptScope::Signed, "000000").await;
    }
    assert!(matches!(
        sf.verify_recovery_code(&u, AttemptScope::Signed, &codes[1])
            .await,
        Err(FactorError::Locked { .. })
    ));
    clock.advance(Duration::minutes(15) + Duration::seconds(1));
    sf.verify_recovery_code(&u, AttemptScope::Signed, &codes[1])
        .await
        .unwrap();

    // Disable removes everything.
    assert!(store.delete_user(&u).await.unwrap() >= 11);
    assert_eq!(sf.status(&u).await.unwrap().enrolled_at, None);
}

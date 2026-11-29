//! TOTP check cost (FEAT-032, B-064): `verify_totp` in-process over the in-memory stores, with a
//! stand-in KMS (the local AES-GCM sealer reporting itself as a KMS, so no network). The budget,
//! p95 <= 15 ms, includes the KMS round-trip: add the KMS's measured latency to this result.
//!
//! Compile under `heavy`, run outside it:
//! `nice -n 19 timeout 30m cargo bench -p sigillr-account --bench totp`.

use std::hint::black_box;
use std::sync::Arc;

use async_trait::async_trait;
use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_account::second_factor::{
    AttemptScope, MemoryAttemptStore, MemoryCodeStore, SecondFactor, SecondFactorConfig,
};
use sigillr_account::totp::{hotp, step};
use sigillr_model::{Clock as _, FixedClock, MemoryAuditSink, UserId};
use sigillr_pki::{LocalSealer, SealError, SealPurpose, Sealed, Sealer, SealerKind};
use time::Duration;
use time::macros::datetime;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

/// The local sealer, reported as a KMS so that enrolment accepts it (bench only).
struct StandInKms(LocalSealer);

#[async_trait]
impl Sealer for StandInKms {
    fn kind(&self) -> SealerKind {
        SealerKind::Kms
    }
    async fn seal(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, SealError> {
        self.0.seal(purpose, context, plaintext).await
    }
    async fn open(
        &self,
        purpose: SealPurpose,
        context: &[u8],
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, SealError> {
        self.0.open(purpose, context, sealed).await
    }
}

fn verify_totp(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let sealer = StandInKms(
        LocalSealer::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").expect("a key"),
    );
    let codes = MemoryCodeStore::default();
    let attempts = MemoryAttemptStore::default();
    let cfg = SecondFactorConfig::default();
    let clock = FixedClock::new(datetime!(2026-06-01 00:00 UTC));
    let audit = MemoryAuditSink::new();
    let slow_hash = Arc::new(Semaphore::new(2));
    let passkeys = sigillr_account::passkey::MemoryPasskeyStore::default();
    let passkey_cfg = sigillr_account::passkey::PasskeyConfig::default();
    let sf = SecondFactor {
        sealer: &sealer,
        codes: &codes,
        attempts: &attempts,
        cfg: &cfg,
        clock: clock.as_ref(),
        audit: &audit,
        slow_hash: &slow_hash,
        passkeys: &passkeys,
        checker: &passkey_cfg,
    };
    let user = UserId::from_registry("bench-1").expect("user id");
    let enrolment = rt.block_on(sf.begin_enrolment(&user)).expect("enrolment");
    let secret = data_encoding::BASE32_NOPAD
        .decode(enrolment.secret_b32.as_bytes())
        .expect("base32");
    let code = |s: &[u8]| format!("{:06}", hotp(s, step(clock.now())));
    rt.block_on(sf.confirm_enrolment(&user, &code(&secret)))
        .expect("confirmed");

    c.bench_function("totp_verify", |b| {
        b.iter(|| {
            // Each check needs a new time step: a step is accepted once.
            clock.advance(Duration::seconds(30));
            let now_code = code(&secret);
            rt.block_on(sf.verify_totp(&user, AttemptScope::Signed, black_box(&now_code)))
                .expect("accepted");
        });
    });
}

criterion_group!(benches, verify_totp);
criterion_main!(benches);

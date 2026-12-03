//! Property tests on the passkey answer's phase-1 parse (FTR-010 §8): it is total, and an `Ok`
//! holds every mandatory part, each within its §3b bound.
//!
//! Allocation is bounded by construction, not measured by an allocator (the workspace forbids
//! `unsafe`; the coordinator's decision of 2026-11-29): every length is checked against its
//! bound before its bytes are decoded, copied or collected. Here, every accepted parse keeps
//! decoded parts whose lengths sum to at most the input's length (fixed overhead: 0 bytes, since
//! each part decodes from its own base64url text, which is longer than it).
//!
//! Proptest runs 2 000 cases per property; `PROPTEST_CASES` overrides it in the full tier.

use std::sync::OnceLock;

use data_encoding::BASE64URL_NOPAD;
use proptest::prelude::*;
use sigillr_account::webauthn::{ParsedAssertion, ParsedRegistration};
use sigillr_testkit::webauthn::SoftAuthenticator;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
}

/// Valid answers from the software authenticator: (registration, assertion) pairs.
fn samples() -> &'static [String] {
    static S: OnceLock<Vec<String>> = OnceLock::new();
    S.get_or_init(|| {
        let create = r#"{"rp":{"id":"example.org","name":"Sigillr"},"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#;
        let get = r#"{"rpId":"example.org","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#;
        let mut out = Vec::new();
        for mut a in [
            SoftAuthenticator::new_es256(),
            SoftAuthenticator::new_ed25519().with_counter(3),
        ] {
            out.push(a.create(create));
            out.push(a.get(get, &[9; 32]));
        }
        out
    })
}

#[derive(Debug, Clone)]
enum Edit {
    Flip(usize, u8),
    Truncate(usize),
    Insert(usize, u8),
}

fn edited(base: &str, edits: &[Edit]) -> Vec<u8> {
    let mut b = base.as_bytes().to_vec();
    for e in edits {
        match *e {
            Edit::Flip(i, x) if !b.is_empty() => {
                let i = i % b.len();
                b[i] ^= x | 1;
            }
            Edit::Truncate(n) => b.truncate(n % (b.len() + 1)),
            Edit::Insert(i, x) => {
                let i = i % (b.len() + 1);
                b.insert(i, x);
            }
            Edit::Flip(..) => {}
        }
    }
    b
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Edit::Flip(i, x)),
        any::<usize>().prop_map(Edit::Truncate),
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Edit::Insert(i, x)),
    ]
}

/// Inputs: arbitrary bytes up to 32 KiB, or a valid answer with flips, truncations and
/// insertions.
pub fn input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..32_768),
        (0..4usize, proptest::collection::vec(edit(), 0..6))
            .prop_map(|(i, e)| edited(&samples()[i], &e)),
    ]
}

/// The response members, read the way the parser reads them: members it does not know are
/// skipped (serde_json does not validate the escapes inside a skipped string, so the oracle
/// must not either).
#[derive(serde::Deserialize)]
struct Oracle {
    response: OracleResponse,
}

#[derive(serde::Deserialize)]
struct OracleResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData", default)]
    authenticator_data: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

fn oracle(bytes: &[u8]) -> OracleResponse {
    serde_json::from_slice::<Oracle>(bytes)
        .expect("Ok means the members are there")
        .response
}

fn unb64(s: &str) -> Vec<u8> {
    BASE64URL_NOPAD.decode(s.as_bytes()).expect("base64url")
}

/// One input through both parsers: never a panic, and an `Ok` that holds every mandatory part
/// exactly as sent, each within its bound, their sum within the input's length.
fn check_parse(bytes: &[u8]) {
    use sigillr_account::webauthn::limits::*;
    if let Ok(p) = ParsedAssertion::parse(bytes) {
        let parts = [
            p.credential_id().len(),
            p.client_data_json().len(),
            p.authenticator_data().len(),
            p.signature().len(),
            p.user_handle().map_or(0, <[u8]>::len),
        ];
        assert!(parts[0] <= MAX_CREDENTIAL_ID && parts[1] <= MAX_CLIENT_DATA);
        assert!((MIN_AUTH_DATA..=MAX_AUTH_DATA).contains(&parts[2]));
        assert!((MIN_SIGNATURE..=MAX_SIGNATURE).contains(&parts[3]) && parts[4] <= MAX_USER_HANDLE);
        assert!(
            parts.iter().sum::<usize>() <= bytes.len(),
            "{parts:?} for {} bytes",
            bytes.len()
        );
        let o = oracle(bytes);
        assert_eq!(p.client_data_json(), unb64(&o.client_data_json).as_slice());
        assert_eq!(
            p.authenticator_data(),
            unb64(&o.authenticator_data.expect("present"))
        );
        assert_eq!(
            p.signature(),
            unb64(&o.signature.expect("present")).as_slice()
        );
    }
    if let Ok(p) = ParsedRegistration::parse(bytes) {
        let (id, cd) = (p.credential_id().len(), p.client_data_json().len());
        assert!(id <= MAX_CREDENTIAL_ID && cd <= MAX_CLIENT_DATA && id + cd <= bytes.len());
        let o = oracle(bytes);
        assert_eq!(p.client_data_json(), unb64(&o.client_data_json).as_slice());
    }
}

#[test]
fn samples_parse() {
    for (i, s) in samples().iter().enumerate() {
        if i % 2 == 0 {
            ParsedRegistration::parse(s.as_bytes()).expect("a valid registration");
        } else {
            ParsedAssertion::parse(s.as_bytes()).expect("a valid assertion");
        }
        check_parse(s.as_bytes());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn parse_is_total_and_bounded(bytes in input()) {
        check_parse(&bytes);
    }
}

// ---- T5: no checked outcome without a complete parse ----

mod boundary {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use sigillr_account::passkey::{
        MemoryPasskeyStore, PasskeyConfig, PasskeyService, PasskeyStore,
    };
    use sigillr_account::second_factor::{
        AttemptPolicy, AttemptScope, AttemptStore, MemoryAttemptStore, MemoryCodeStore,
        SecondFactor, SecondFactorConfig,
    };
    use sigillr_account::webauthn::{
        AssertionChecker, AssertionOutcome, CheckError, CoseKey, CredentialRecord, ParsedAssertion,
    };
    use sigillr_model::{FixedClock, MemoryAuditSink, UserId};
    use sigillr_pki::{LocalSealer, SealPurpose, Sealer as _};
    use sigillr_private::{
        AttemptState, ChallengePurpose, ChallengeRow, PasskeyRow, PasskeySummary, PrivateError,
    };
    use sigillr_testkit::webauthn::SoftAuthenticator;
    use time::OffsetDateTime;
    use uuid::Uuid;

    #[derive(Default)]
    pub struct Spies {
        pub store: AtomicUsize,
        pub checks: AtomicUsize,
        pub failures: AtomicUsize,
    }

    pub struct SpyStore<'a>(pub &'a MemoryPasskeyStore, pub &'a Spies);
    pub struct SpyChecker<'a>(pub &'a PasskeyConfig, pub &'a Spies);
    pub struct SpyAttempts<'a>(pub &'a MemoryAttemptStore, pub &'a Spies);

    #[async_trait]
    impl PasskeyStore for SpyStore<'_> {
        async fn handle(&self, u: &UserId) -> Result<Option<Vec<u8>>, PrivateError> {
            self.1.store.fetch_add(1, Ordering::SeqCst);
            self.0.handle(u).await
        }
        async fn ensure_handle(
            &self,
            u: &UserId,
            f: &[u8; 32],
            n: OffsetDateTime,
        ) -> Result<Vec<u8>, PrivateError> {
            self.0.ensure_handle(u, f, n).await
        }
        async fn put_challenge(&self, c: &ChallengeRow) -> Result<(), PrivateError> {
            self.0.put_challenge(c).await
        }
        async fn take_challenge(
            &self,
            s: &[u8; 32],
            p: ChallengePurpose,
            se: &str,
            n: OffsetDateTime,
        ) -> Result<Option<Option<UserId>>, PrivateError> {
            self.1.store.fetch_add(1, Ordering::SeqCst);
            self.0.take_challenge(s, p, se, n).await
        }
        async fn count(&self, u: &UserId) -> Result<u32, PrivateError> {
            self.0.count(u).await
        }
        async fn credential_known(&self, c: &[u8]) -> Result<bool, PrivateError> {
            self.0.credential_known(c).await
        }
        async fn credential_ids(&self, u: &UserId) -> Result<Vec<Vec<u8>>, PrivateError> {
            self.0.credential_ids(u).await
        }
        async fn insert(&self, r: &PasskeyRow) -> Result<bool, PrivateError> {
            self.0.insert(r).await
        }
        async fn by_credential(
            &self,
            u: &UserId,
            c: &[u8],
        ) -> Result<Option<PasskeyRow>, PrivateError> {
            self.1.store.fetch_add(1, Ordering::SeqCst);
            self.0.by_credential(u, c).await
        }
        async fn list(&self, u: &UserId) -> Result<Vec<PasskeySummary>, PrivateError> {
            self.0.list(u).await
        }
        async fn set_count(&self, i: Uuid, o: u32, n: u32) -> Result<bool, PrivateError> {
            self.0.set_count(i, o, n).await
        }
        async fn remove(&self, u: &UserId, i: Uuid) -> Result<bool, PrivateError> {
            self.0.remove(u, i).await
        }
    }

    impl AssertionChecker for SpyChecker<'_> {
        fn check_assertion(
            &self,
            c: &[u8; 32],
            p: &ParsedAssertion,
            r: &CredentialRecord,
            h: &[u8],
        ) -> Result<AssertionOutcome, CheckError> {
            self.1.checks.fetch_add(1, Ordering::SeqCst);
            self.0.check_assertion(c, p, r, h)
        }
    }

    #[async_trait]
    impl AttemptStore for SpyAttempts<'_> {
        async fn locked_until(
            &self,
            s: &str,
            n: OffsetDateTime,
        ) -> Result<Option<OffsetDateTime>, PrivateError> {
            self.0.locked_until(s, n).await
        }
        async fn record_failure(
            &self,
            s: &str,
            u: &UserId,
            p: AttemptPolicy,
            n: OffsetDateTime,
        ) -> Result<AttemptState, PrivateError> {
            self.1.failures.fetch_add(1, Ordering::SeqCst);
            self.0.record_failure(s, u, p, n).await
        }
        async fn clear(&self, s: &str) -> Result<(), PrivateError> {
            self.0.clear(s).await
        }
    }

    const SEAL_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    /// One identity with one ES256 passkey and an issued recovery challenge: `make` derives the
    /// input from the valid answer to it, and the input goes through `verify_passkey` (the path
    /// `prove_second_factor` takes for a passkey) with spies. Returns whether `parse` accepted
    /// the input, and what the spies saw.
    pub async fn run(make: impl FnOnce(&str) -> Vec<u8>) -> (bool, Spies) {
        let spies = Spies::default();
        let sealer = LocalSealer::from_base64(SEAL_KEY).unwrap();
        let store = MemoryPasskeyStore::default();
        let codes = MemoryCodeStore::default();
        let attempts = MemoryAttemptStore::default();
        let cfg = SecondFactorConfig::default();
        let pk = PasskeyConfig {
            rp_id: "example.org".into(),
            origin: "https://example.org".into(),
        };
        let clock = FixedClock::new(OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap());
        let audit = MemoryAuditSink::new();
        let slow = Arc::new(tokio::sync::Semaphore::new(1));
        let user = UserId::from_registry("prop-user").unwrap();
        let mut a = SoftAuthenticator::new_es256();
        let handle = store
            .ensure_handle(&user, &[5; 32], clock.now_utc())
            .await
            .unwrap();
        let key = CoseKey::Es256 {
            point: a.public_key_bytes().try_into().unwrap(),
        };
        let mut ctx = user.as_str().as_bytes().to_vec();
        ctx.push(0);
        ctx.extend_from_slice(&a.credential_id());
        let sealed = sealer
            .seal(SealPurpose::PasskeyKey, &ctx, &key.to_stored())
            .await
            .unwrap();
        store
            .insert(&PasskeyRow {
                id: Uuid::new_v4(),
                user_id: user.clone(),
                credential_id: a.credential_id(),
                public_key_ct: sealed.bytes,
                public_key_scheme: format!("{}:k", sealed.scheme),
                sign_count: 0,
                created_at: clock.now_utc(),
            })
            .await
            .unwrap();
        let svc = PasskeyService {
            store: &store,
            codes: &codes,
            sealer: &sealer,
            cfg: &pk,
            key_ref: "k",
            clock: clock.as_ref(),
            audit: &audit,
        };
        let opts = svc.begin_recovery("s").await.unwrap().json;
        let input = make(&a.get(&opts, &handle));
        let response = String::from_utf8_lossy(&input).into_owned();
        let parsed_ok = ParsedAssertion::parse(response.as_bytes()).is_ok();
        let spy_store = SpyStore(&store, &spies);
        let spy_checker = SpyChecker(&pk, &spies);
        let spy_attempts = SpyAttempts(&attempts, &spies);
        let sf = SecondFactor {
            sealer: &sealer,
            codes: &codes,
            attempts: &spy_attempts,
            cfg: &cfg,
            clock: clock.as_ref(),
            audit: &audit,
            slow_hash: &slow,
            passkeys: &spy_store,
            checker: &spy_checker,
        };
        let _ = sf
            .verify_passkey(&user, AttemptScope::Recovery, &response, "s")
            .await;
        (parsed_ok, spies)
    }

    /// `FixedClock`'s time without the `Clock` trait in scope.
    trait NowUtc {
        fn now_utc(&self) -> OffsetDateTime;
    }
    impl NowUtc for Arc<FixedClock> {
        fn now_utc(&self) -> OffsetDateTime {
            sigillr_model::Clock::now(self.as_ref())
        }
    }
}

fn runtime() -> &'static tokio::runtime::Runtime {
    static R: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    R.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime")
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn checked_outcome_needs_complete_parse(
        raw in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..4096)),
        edits in proptest::collection::vec(edit(), 0..4),
    ) {
        let (parsed_ok, spies) = runtime().block_on(boundary::run(|valid| match raw {
            Some(r) => r,
            None => edited(valid, &edits),
        }));
        let reached = spies.store.load(std::sync::atomic::Ordering::SeqCst)
            + spies.checks.load(std::sync::atomic::Ordering::SeqCst);
        let failures = spies.failures.load(std::sync::atomic::Ordering::SeqCst);
        if reached > 0 {
            prop_assert!(parsed_ok, "a spy saw a call for an input parse refused");
        }
        if !parsed_ok {
            prop_assert_eq!((reached, failures), (0, 0));
        }
    }
}

//! The provider's signing keys: which key signs, which keys are published, rotation and
//! compromise (ADR-0003, FEAT-018).
//!
//! Keys live in the private store (`oidc_signing_keys`). The private halves are PKCS#8 DER,
//! sealed with [`SealPurpose::SigningKey`] and the `kid` as context, and opened only into the
//! in-memory snapshot, which is rebuilt every 60 s.
//!
//! Rotation, per algorithm (ES256 and RS256), run hourly by the job `oidc-key-rotation`:
//! 1. no usable key: create one that is published and signs from now (`oidc.key_bootstrap` on
//!    first start, `oidc.key_replaced` after a compromise);
//! 2. from 7 days before the active key stops signing, and if no next key exists: create the next
//!    key, published now and signing from the active key's `sign_until` for 90 days;
//! 3. every key leaves JWKS 14 days after it stops signing, and its private half is erased then.

use std::sync::Arc;

use sigillr_account::{Job, JobError};
use sigillr_model::Clock;
use sigillr_pki::crypto::{CryptoError, PrivateKey};
use sigillr_pki::seal::{SealError, SealPurpose, Sealed, Sealer};
use sigillr_private::{GrantId, PrivateError, PrivateStore, RevokeReason, SigningKeyRow};
use time::{Duration, OffsetDateTime};
use tokio::sync::Mutex;

use crate::jwks::{Jwk, JwkSet};
use crate::jws::{Alg, JwsError, sign_compact, verify_compact};

/// The job's name, as `sigillr jobs run` names it.
pub const ROTATION_JOB: &str = "oidc-key-rotation";

/// The advisory lock rotation runs under: the scheduler's lock for [`ROTATION_JOB`], so a
/// rotation started outside the scheduler (compromise) never runs beside the job.
pub const ROTATION_LOCK: &str = "job:oidc-key-rotation";

/// Both algorithms the provider signs with.
const ALGS: [Alg; 2] = [Alg::ES256, Alg::RS256];

/// How long a snapshot is used before it is rebuilt.
const SNAPSHOT_TTL: Duration = Duration::seconds(60);

/// How long the last snapshot is still served when the private store cannot be read.
const SNAPSHOT_MAX_STALE: Duration = Duration::hours(1);

/// The key lifetimes (ADR-0003) and the RSA size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPolicy {
    /// How long a key signs (`SIGILLR_OIDC_KEY_LIFETIME`, 90 days).
    pub lifetime: Duration,
    /// How long before it signs a next key is published (`SIGILLR_OIDC_KEY_PREPUBLISH`, 7 days).
    pub prepublish: Duration,
    /// How long after it stops signing a key stays published (`SIGILLR_OIDC_KEY_OVERLAP`, 14 days).
    pub overlap: Duration,
    /// The RSA modulus size (`SIGILLR_OIDC_RSA_BITS`, 2048).
    pub rsa_bits: usize,
}

impl Default for KeyPolicy {
    fn default() -> Self {
        Self {
            lifetime: Duration::days(90),
            prepublish: Duration::days(7),
            overlap: Duration::days(14),
            rsa_bits: 2048,
        }
    }
}

/// Why a key operation failed.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// No usable key of this algorithm (none active, or the sealer is down): the token endpoint
    /// answers 503 (ADR-0003); no other algorithm is used instead.
    #[error("no usable {alg:?} signing key")]
    Unavailable {
        /// The algorithm asked for.
        alg: Alg,
    },
    /// The private store failed.
    #[error("private store: {0}")]
    Store(#[from] PrivateError),
    /// The sealer failed.
    #[error("sealer: {0}")]
    Seal(#[from] SealError),
    /// Key generation or encoding failed.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    /// Signing failed.
    #[error("signing: {0}")]
    Sign(#[from] JwsError),
    /// No key has this `kid`.
    #[error("no signing key {0:?}")]
    UnknownKid(String),
}

/// What one rotation did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationReport {
    /// The keys created, with their algorithm.
    pub created: Vec<(Alg, String)>,
    /// The kids whose private half was erased because they retired.
    pub erased: Vec<String>,
}

/// One key in the snapshot.
struct Entry {
    kid: String,
    alg: Alg,
    jwk: Jwk,
    publish_at: OffsetDateTime,
    sign_from: OffsetDateTime,
    sign_until: OffsetDateTime,
    retire_at: OffsetDateTime,
    compromised: bool,
    /// The opened private key, for keys that may still sign; `None` when it could not be opened.
    key: Option<PrivateKey>,
}

/// The keys as last read, with the private halves of those that may still sign.
struct Snapshot {
    taken_at: OffsetDateTime,
    entries: Vec<Entry>,
}

impl Snapshot {
    /// Every key published by `now` that is not compromised and whose `retire_at` is after
    /// `now - window` (FTR-009: the keys an ID token hint may be signed with).
    fn hint_jwks(&self, now: OffsetDateTime, window: Duration) -> JwkSet {
        JwkSet {
            keys: self
                .entries
                .iter()
                .filter(|e| !e.compromised && e.publish_at <= now && e.retire_at > now - window)
                .map(|e| e.jwk.clone())
                .collect(),
        }
    }

    fn jwks(&self, now: OffsetDateTime) -> JwkSet {
        JwkSet {
            keys: self
                .entries
                .iter()
                .filter(|e| !e.compromised && e.publish_at <= now && now < e.retire_at)
                .map(|e| e.jwk.clone())
                .collect(),
        }
    }

    /// The key that signs `alg` now: not compromised, `sign_from <= now < sign_until`, and the
    /// latest `sign_from` when a replacement overlaps a scheduled next key.
    fn signer(&self, alg: Alg, now: OffsetDateTime) -> Option<(&str, &PrivateKey)> {
        self.entries
            .iter()
            .filter(|e| e.alg == alg && !e.compromised && e.sign_from <= now && now < e.sign_until)
            .filter_map(|e| e.key.as_ref().map(|k| (e, k)))
            .max_by_key(|(e, _)| e.sign_from)
            .map(|(e, k)| (e.kid.as_str(), k))
    }
}

/// The provider's signing keys.
pub struct SigningKeys {
    store: PrivateStore,
    sealer: Arc<dyn Sealer>,
    clock: Arc<dyn Clock>,
    policy: KeyPolicy,
    snapshot: Mutex<Option<Arc<Snapshot>>>,
}

impl std::fmt::Debug for SigningKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeys")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl SigningKeys {
    /// The key set on `store`, sealing with `sealer`.
    pub fn new(
        store: PrivateStore,
        sealer: Arc<dyn Sealer>,
        clock: Arc<dyn Clock>,
        policy: KeyPolicy,
    ) -> Self {
        Self {
            store,
            sealer,
            clock,
            policy,
            snapshot: Mutex::new(None),
        }
    }

    /// Signs `claims` with the active key of `alg`; never with another algorithm.
    pub async fn sign(
        &self,
        alg: Alg,
        typ: Option<&str>,
        claims: &serde_json::Value,
    ) -> Result<String, KeyError> {
        let now = self.clock.now();
        let snap = self.snapshot(now).await?;
        let (kid, key) = snap.signer(alg, now).ok_or(KeyError::Unavailable { alg })?;
        Ok(sign_compact(alg, kid, typ, claims, key)?)
    }

    /// Every key with `publish_at <= now < retire_at` that is not compromised.
    pub async fn jwks(&self) -> Result<JwkSet, KeyError> {
        let now = self.clock.now();
        Ok(self.snapshot(now).await?.jwks(now))
    }

    /// Every non-compromised key published by now whose `retire_at` is after `now - window`: the
    /// keys an ID token hint may be signed with (window = `SIGILLR_REFRESH_ABSOLUTE`, FTR-009).
    /// A retired key's public half stays in its row, so a hint signed late in a key's life
    /// still verifies while a grant made with it may live.
    pub async fn hint_keys(&self, window: Duration) -> Result<JwkSet, KeyError> {
        let now = self.clock.now();
        Ok(self.snapshot(now).await?.hint_jwks(now, window))
    }

    /// Verifies a token this provider signed, against the published keys, for `typ`.
    pub async fn verify_own(&self, token: &str, typ: &str) -> Result<serde_json::Value, JwsError> {
        let jwks = self.jwks().await.map_err(|e| {
            tracing::warn!(error = %e, "no key set to verify against");
            JwsError::UnknownKid
        })?;
        verify_compact(token, &jwks, &ALGS, Some(typ)).map(|(_, claims)| claims)
    }

    /// One rotation (the job [`ROTATION_JOB`]); the caller holds [`ROTATION_LOCK`].
    pub async fn rotate(&self) -> Result<RotationReport, KeyError> {
        let now = self.clock.now();
        let keys = self.store.signing_keys();
        let mut report = RotationReport {
            erased: keys.erase_retired(now).await?,
            ..RotationReport::default()
        };
        for kid in &report.erased {
            tracing::info!(event = "oidc.key_erased", kid = %kid, "retired signing key erased");
        }
        let rows = keys.list().await?;
        for alg in ALGS {
            let of_alg: Vec<&SigningKeyRow> = rows.iter().filter(|r| r.alg == alg.name()).collect();
            let usable = |r: &&&SigningKeyRow| r.compromised_at.is_none();
            let active = of_alg
                .iter()
                .filter(usable)
                .filter(|r| r.private_sealed.is_some() && r.sign_from <= now && now < r.sign_until)
                .max_by_key(|r| r.sign_from);
            match active {
                None => {
                    let kid = self.create(alg, now, now, now).await?;
                    if of_alg.is_empty() {
                        tracing::info!(event = "oidc.key_bootstrap", alg = alg.name(), kid = %kid,
                            "first signing key created; no pre-publication possible");
                    } else {
                        tracing::warn!(event = "oidc.key_replaced", alg = alg.name(), kid = %kid,
                            "no usable signing key; a new one signs from now");
                    }
                    report.created.push((alg, kid));
                }
                Some(active) => {
                    let due = now >= active.sign_until - self.policy.prepublish;
                    let has_next = of_alg
                        .iter()
                        .filter(usable)
                        .any(|r| r.sign_from > active.sign_from);
                    if due && !has_next {
                        let kid = self.create(alg, now, now, active.sign_until).await?;
                        tracing::info!(event = "oidc.key_next", alg = alg.name(), kid = %kid,
                            sign_from = %active.sign_until, "next signing key published");
                        report.created.push((alg, kid));
                    }
                }
            }
        }
        if !report.created.is_empty() || !report.erased.is_empty() {
            self.invalidate().await;
        }
        Ok(report)
    }

    /// Marks `kid` compromised, which drops it from JWKS at once and erases its sealed private
    /// half in the same statement (the public half and the row stay); revokes every live grant that
    /// obtained tokens while it signed; then rotates under [`ROTATION_LOCK`], which makes a
    /// replacement active at once. Returns the grants revoked.
    pub async fn mark_compromised(&self, kid: &str) -> Result<Vec<GrantId>, KeyError> {
        let now = self.clock.now();
        let row = self
            .store
            .signing_keys()
            .mark_compromised(kid, now)
            .await?
            .ok_or_else(|| KeyError::UnknownKid(kid.to_owned()))?;
        self.invalidate().await;
        tracing::warn!(event = "oidc.key_compromised", kid = %kid, "signing key marked compromised");
        let candidates = self
            .store
            .signing_keys()
            .live_grants_signed_during(row.sign_from, row.sign_until, now)
            .await?;
        let mut revoked = Vec::with_capacity(candidates.len());
        for id in candidates {
            if self
                .store
                .grants()
                .revoke(id, RevokeReason::SigningKeyCompromised, now)
                .await?
            {
                revoked.push(id);
            }
        }
        self.store
            .with_advisory_lock(ROTATION_LOCK, || self.rotate())
            .await??;
        Ok(revoked)
    }

    /// Generates, seals and stores a key of `alg`; returns its kid.
    async fn create(
        &self,
        alg: Alg,
        now: OffsetDateTime,
        publish_at: OffsetDateTime,
        sign_from: OffsetDateTime,
    ) -> Result<String, KeyError> {
        let bits = self.policy.rsa_bits;
        let key = tokio::task::spawn_blocking(move || match alg {
            Alg::ES256 => PrivateKey::generate_p256(),
            Alg::RS256 => PrivateKey::generate_rsa(bits),
        })
        .await
        .map_err(|_| KeyError::Unavailable { alg })??;
        let jwk = Jwk::from_public(&key.public_key()?, alg);
        let kid = jwk.kid.clone().unwrap_or_else(|| jwk.thumbprint());
        let der = key.to_pkcs8_der()?;
        let sealed = self
            .sealer
            .seal(SealPurpose::SigningKey, kid.as_bytes(), &der)
            .await?;
        let sign_until = sign_from + self.policy.lifetime;
        let public_jwk =
            serde_json::to_value(&jwk).map_err(|_| KeyError::Sign(JwsError::Malformed))?;
        self.store
            .signing_keys()
            .insert(&SigningKeyRow {
                kid: kid.clone(),
                alg: alg.name().to_owned(),
                public_jwk,
                private_sealed: Some(sealed.bytes),
                seal_scheme: Some(sealed.scheme),
                created_at: now,
                publish_at,
                sign_from,
                sign_until,
                retire_at: sign_until + self.policy.overlap,
                compromised_at: None,
            })
            .await?;
        Ok(kid)
    }

    async fn invalidate(&self) {
        *self.snapshot.lock().await = None;
    }

    /// The snapshot, rebuilt when older than 60 s. When the store cannot be read the last one
    /// is served for up to 1 h.
    async fn snapshot(&self, now: OffsetDateTime) -> Result<Arc<Snapshot>, KeyError> {
        let mut cached = self.snapshot.lock().await;
        if let Some(s) = cached.as_ref()
            && now - s.taken_at < SNAPSHOT_TTL
            && now >= s.taken_at
        {
            return Ok(Arc::clone(s));
        }
        match self.load(now).await {
            Ok(s) => {
                let s = Arc::new(s);
                *cached = Some(Arc::clone(&s));
                Ok(s)
            }
            Err(e) => match cached.as_ref() {
                Some(s) if now - s.taken_at < SNAPSHOT_MAX_STALE => {
                    tracing::warn!(error = %e, "signing keys unreadable; serving the last snapshot");
                    Ok(Arc::clone(s))
                }
                _ => Err(e),
            },
        }
    }

    async fn load(&self, now: OffsetDateTime) -> Result<Snapshot, KeyError> {
        let rows = self.store.signing_keys().list().await?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(alg) = Alg::from_name(&row.alg) else {
                tracing::warn!(kid = %row.kid, alg = %row.alg, "signing key of an unknown algorithm skipped");
                continue;
            };
            let jwk: Jwk = match serde_json::from_value(row.public_jwk.clone()) {
                Ok(j) => j,
                Err(e) => {
                    tracing::warn!(kid = %row.kid, error = %e, "signing key with an unreadable JWK skipped");
                    continue;
                }
            };
            let compromised = row.compromised_at.is_some();
            let may_sign = !compromised && now < row.sign_until && now < row.retire_at;
            let key = match (&row.private_sealed, &row.seal_scheme) {
                (Some(bytes), Some(scheme)) if may_sign => {
                    match self.open(&row.kid, scheme, bytes).await {
                        Ok(k) => Some(k),
                        Err(e) => {
                            tracing::warn!(kid = %row.kid, error = %e, "signing key could not be opened");
                            None
                        }
                    }
                }
                _ => None,
            };
            entries.push(Entry {
                kid: row.kid,
                alg,
                jwk,
                publish_at: row.publish_at,
                sign_from: row.sign_from,
                sign_until: row.sign_until,
                retire_at: row.retire_at,
                compromised,
                key,
            });
        }
        Ok(Snapshot {
            taken_at: now,
            entries,
        })
    }

    async fn open(&self, kid: &str, scheme: &str, bytes: &[u8]) -> Result<PrivateKey, KeyError> {
        let sealed = Sealed {
            scheme: scheme.to_owned(),
            bytes: bytes.to_vec(),
        };
        let der = self
            .sealer
            .open(SealPurpose::SigningKey, kid.as_bytes(), &sealed)
            .await?;
        Ok(PrivateKey::from_pkcs8_der(&der)?)
    }
}

/// The hourly job `oidc-key-rotation`; the scheduler runs it under [`ROTATION_LOCK`].
pub fn rotation_job(keys: Arc<SigningKeys>) -> Job {
    Job {
        name: ROTATION_JOB,
        every: std::time::Duration::from_secs(3600),
        run: Arc::new(move || {
            let keys = Arc::clone(&keys);
            Box::pin(async move {
                keys.rotate()
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use secrecy::SecretString;
    use sigillr_model::FixedClock;
    use sigillr_pki::seal::LocalSealer;
    use sigillr_private::PrivateConfig;
    use sigillr_testkit::pg::TestDb;
    use time::macros::datetime;

    use super::*;

    fn entry(
        kid: &str,
        publish_at: OffsetDateTime,
        retire_at: OffsetDateTime,
        compromised: bool,
    ) -> Entry {
        let jwk: Jwk = serde_json::from_value(serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "kid": kid
        }))
        .expect("a JWK");
        Entry {
            kid: kid.to_owned(),
            alg: Alg::ES256,
            jwk,
            publish_at,
            sign_from: publish_at,
            sign_until: retire_at - Duration::days(14),
            retire_at,
            compromised,
            key: None,
        }
    }

    /// FTR-009 R-3 support: hint keys are the published keys plus those retired within the
    /// window, never a compromised or not yet published one.
    #[test]
    fn hint_keys_include_recently_retired_not_compromised() {
        let now = datetime!(2026-06-01 00:00 UTC);
        let window = Duration::days(30);
        let snap = Snapshot {
            taken_at: now,
            entries: vec![
                entry(
                    "live",
                    now - Duration::days(10),
                    now + Duration::days(80),
                    false,
                ),
                entry(
                    "retired-10d",
                    now - Duration::days(120),
                    now - Duration::days(10),
                    false,
                ),
                entry(
                    "retired-40d",
                    now - Duration::days(150),
                    now - Duration::days(40),
                    false,
                ),
                entry(
                    "compromised",
                    now - Duration::days(10),
                    now + Duration::days(80),
                    true,
                ),
                entry(
                    "next",
                    now + Duration::days(1),
                    now + Duration::days(120),
                    false,
                ),
            ],
        };
        let kids = |set: JwkSet| {
            set.keys
                .into_iter()
                .map(|k| k.kid.expect("kid"))
                .collect::<Vec<_>>()
        };
        assert_eq!(kids(snap.hint_jwks(now, window)), ["live", "retired-10d"]);
        assert_eq!(kids(snap.jwks(now)), ["live"], "jwks() is unchanged");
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

    fn sealer() -> Arc<dyn Sealer> {
        // 32 zero bytes, base64: a test key.
        Arc::new(
            LocalSealer::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                .expect("test key"),
        )
    }

    /// The ADR-0003 Keys compliance test: with a fixed clock moved hour by hour over 200 days,
    /// JWKS holds each next key from 7 days before it signs, and each old key until 14 days
    /// after it stops; the signing key is always published; retired keys lose their private half.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn rotation_publishes_next_7d_early_and_keeps_old_14d() {
        let db = TestDb::new();
        let store = store(&db).await;
        let t0 = datetime!(2026-01-01 00:00 UTC);
        let clock = FixedClock::new(t0);
        let policy = KeyPolicy::default();
        let keys = SigningKeys::new(store.clone(), sealer(), clock.clone(), policy);

        // kid -> (first hour published, last hour published, first hour signing, last hour signing)
        type Seen = (
            OffsetDateTime,
            OffsetDateTime,
            Option<OffsetDateTime>,
            Option<OffsetDateTime>,
        );
        let mut seen: HashMap<String, Seen> = HashMap::new();
        let claims = serde_json::json!({"iss": "https://sigillr.test", "sub": "u"});
        let hours = 200 * 24;
        for h in 0..=hours {
            let now = t0 + Duration::hours(h);
            clock.set(now);
            keys.rotate().await.expect("rotate");
            let jwks = keys.jwks().await.expect("jwks");
            for jwk in &jwks.keys {
                let kid = jwk.kid.clone().expect("kid");
                let e = seen.entry(kid).or_insert((now, now, None, None));
                e.1 = now;
            }
            for alg in ALGS {
                let token = keys.sign(alg, Some("JWT"), &claims).await.expect("sign");
                // The signing key is published: the token verifies against JWKS.
                let (header, _) = verify_compact(&token, &jwks, &[alg], Some("JWT"))
                    .unwrap_or_else(|e| panic!("hour {h}: {alg:?} token does not verify: {e}"));
                let kid = header.kid.expect("kid");
                let e = seen.get_mut(&kid).expect("signing key is in JWKS");
                e.2.get_or_insert(now);
                e.3 = Some(now);
            }
            // Exactly one current and at most one next key per algorithm are published.
            for alg in ALGS {
                let n = jwks.keys.iter().filter(|k| k.kty_alg() == alg).count();
                assert!((1..=2).contains(&n), "hour {h}: {n} {alg:?} keys published");
            }
        }

        let rows = store.signing_keys().list().await.expect("list");
        let end = t0 + Duration::hours(hours);
        // Days 0-90, 90-180, 180-270, per algorithm.
        assert_eq!(rows.len(), 6, "three generations of two algorithms");
        for row in &rows {
            let (first_pub, last_pub, first_sign, last_sign) =
                *seen.get(&row.kid).expect("every key was published");
            let first_sign = first_sign.expect("every key signed");
            let last_sign = last_sign.expect("every key signed");
            assert_eq!(
                first_sign, row.sign_from,
                "{}: signs from sign_from",
                row.kid
            );
            if row.sign_from == t0 {
                assert_eq!(first_pub, t0, "bootstrap key published at once");
            } else {
                assert!(
                    first_sign - first_pub >= policy.prepublish,
                    "{}: published {} before it signs",
                    row.kid,
                    first_sign - first_pub
                );
                assert_eq!(row.publish_at, row.sign_from - policy.prepublish);
            }
            assert_eq!(row.retire_at, row.sign_until + policy.overlap);
            if row.retire_at <= end {
                assert_eq!(last_sign, row.sign_until - Duration::hours(1));
                assert!(
                    last_pub - last_sign >= policy.overlap - Duration::hours(1),
                    "{}: published only {} after it last signed",
                    row.kid,
                    last_pub - last_sign
                );
                assert_eq!(last_pub, row.retire_at - Duration::hours(1));
                assert!(
                    row.private_sealed.is_none(),
                    "{}: retired key erased",
                    row.kid
                );
                assert!(row.seal_scheme.is_none());
            } else {
                assert!(row.private_sealed.is_some(), "{}: live key kept", row.kid);
            }
        }
    }

    /// T9: marking a key compromised erases its private half, unpublishes it, makes tokens it
    /// signed unverifiable, and a restart (fresh key set on the same store) loads cleanly.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs PostgreSQL: make test-pg"]
    async fn compromised_key_private_half_erased() {
        let db = TestDb::new();
        let store = store(&db).await;
        let clock = FixedClock::new(datetime!(2026-01-01 00:00 UTC));
        let keys = SigningKeys::new(store.clone(), sealer(), clock.clone(), KeyPolicy::default());
        keys.rotate().await.expect("rotate");
        let claims = serde_json::json!({"iss": "https://sigillr.test", "sub": "u"});
        let token = keys
            .sign(Alg::ES256, Some("JWT"), &claims)
            .await
            .expect("sign");
        let jwks = keys.jwks().await.expect("jwks");
        let (header, _) =
            verify_compact(&token, &jwks, &[Alg::ES256], Some("JWT")).expect("verifies before");
        let kid = header.kid.expect("kid");

        keys.mark_compromised(&kid).await.expect("compromise");

        let row = store
            .signing_keys()
            .get(&kid)
            .await
            .expect("get")
            .expect("row stays");
        assert!(row.private_sealed.is_none() && row.seal_scheme.is_none());
        assert!(row.compromised_at.is_some());
        let set = keys.jwks().await.expect("jwks");
        assert!(
            set.keys
                .iter()
                .all(|k| k.kid.as_deref() != Some(kid.as_str()))
        );
        assert!(keys.verify_own(&token, "JWT").await.is_err(), "refused");

        let restarted = SigningKeys::new(store, sealer(), clock, KeyPolicy::default());
        let set = restarted.jwks().await.expect("jwks after restart");
        assert!(
            set.keys
                .iter()
                .all(|k| k.kid.as_deref() != Some(kid.as_str()))
        );
        restarted
            .sign(Alg::ES256, Some("JWT"), &claims)
            .await
            .expect("replacement signs after restart");
    }
}

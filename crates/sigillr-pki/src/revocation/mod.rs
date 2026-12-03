//! A CA-issued certificate's revocation status, as the login check consumes it.
//!
//! The types were made by FEAT-016 T4; FEAT-017 adds the freshness rule and caches ([`cache`]),
//! the fetchers ([`fetch`]), and the checker.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use der::{Decode, Encode};
use sigillr_model::{Clock, Fingerprint, UserId};
use time::OffsetDateTime;
use url::Url;
use x509_cert::Certificate;

use crate::cert::{CertError, ClientCert};
use crate::crypto;
use crate::trust::VerifiedIssuer;
use cache::{Fresh, FreshCache};
use crl::ParsedCrl;
use fetch::Fetch;
use ocsp::{Freshness, OcspAnswer};

pub mod cache;
pub mod crl;
pub mod fetch;
pub mod ocsp;

/// The revocation settings (`SIGILLR_REVOCATION_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationConfig {
    /// The longest an answer is reused, whatever its nextUpdate (`SIGILLR_REVOCATION_CACHE_MAX`).
    pub max_cache_age: Duration,
    /// The clock skew allowed on an answer's thisUpdate (`SIGILLR_REVOCATION_SKEW`).
    pub skew: Duration,
    /// The limit for one request (`SIGILLR_REVOCATION_FETCH_TIMEOUT`).
    pub fetch_timeout: Duration,
    /// The limit for a whole check, every source together (`SIGILLR_REVOCATION_TOTAL_TIMEOUT`).
    pub total_timeout: Duration,
    /// The largest OCSP response read.
    pub ocsp_max_bytes: usize,
    /// The largest CRL read.
    pub crl_max_bytes: usize,
    /// The memory the parsed CRLs may take (`SIGILLR_REVOCATION_CRL_CACHE_BYTES`).
    pub crl_cache_bytes: u64,
    /// Whether responders on internal addresses may be reached
    /// (`SIGILLR_REVOCATION_ALLOW_PRIVATE_ADDRESSES`).
    pub allow_private_addresses: bool,
}

impl RevocationConfig {
    /// The upper bound of `max_cache_age`: never raised by configuration (Q-28).
    pub const MAX_CACHE_AGE_BOUND: Duration = Duration::from_secs(3600);
}

impl Default for RevocationConfig {
    fn default() -> Self {
        RevocationConfig {
            max_cache_age: Self::MAX_CACHE_AGE_BOUND,
            skew: Duration::from_secs(5 * 60),
            fetch_timeout: Duration::from_secs(3),
            total_timeout: Duration::from_secs(6),
            ocsp_max_bytes: 64 * 1024,
            crl_max_bytes: 20 * 1024 * 1024,
            crl_cache_bytes: 64 * 1024 * 1024,
            allow_private_addresses: false,
        }
    }
}

/// Where a status answer came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// An OCSP response stapled in the request.
    Staple,
    /// The OCSP responder named in Authority Information Access.
    Ocsp,
    /// A CRL named in CRL Distribution Points.
    Crl,
}

impl Source {
    /// The stored spelling (`ocsp`, `crl`, `staple`).
    pub fn name(&self) -> &'static str {
        match self {
            Source::Staple => "staple",
            Source::Ocsp => "ocsp",
            Source::Crl => "crl",
        }
    }

    /// The source a stored spelling names.
    pub fn from_name(name: &str) -> Option<Source> {
        match name {
            "staple" => Some(Source::Staple),
            "ocsp" => Some(Source::Ocsp),
            "crl" => Some(Source::Crl),
            _ => None,
        }
    }
}

/// The revocation status of a CA-issued certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaStatus {
    /// Not revoked.
    Good {
        /// Where the answer came from.
        source: Source,
        /// Until when the answer may be reused; `None`: not reusable.
        fresh_until: Option<OffsetDateTime>,
    },
    /// Revoked by its issuing CA.
    Revoked {
        /// Where the answer came from.
        source: Source,
        /// When the CA revoked it.
        revoked_at: OffsetDateTime,
        /// The CA's reason, when it gave one.
        reason: Option<CrlReason>,
        /// The issuing CA's distinguished name.
        issuer_dn: String,
    },
    /// No source gave a fresh answer.
    Unknown {
        /// Why each source gave no fresh answer, for logs and metrics.
        tried: Vec<Attempt>,
    },
    /// The issuing CA suspended the certificate (certificateHold): not usable, not final
    /// (FTR-013).
    Held {
        /// Where the answer came from.
        source: Source,
        /// When the CA put the certificate on hold (its revocationTime).
        held_at: OffsetDateTime,
        /// Until when the answer may be reused; `None`: not reusable.
        fresh_until: Option<OffsetDateTime>,
        /// The issuing CA's distinguished name.
        issuer_dn: String,
    },
}

impl CaStatus {
    /// The status a "revoked" or "listed" answer means (FTR-013): `certificateHold` is
    /// [`CaStatus::Held`]; `removeFromCRL` lifts a hold, so it is [`CaStatus::Good`] (outside a
    /// delta CRL it is non-conformant, but a responder that says it means the hold was lifted);
    /// any other reason, or none, is [`CaStatus::Revoked`], final.
    pub fn from_revoked(
        source: Source,
        revoked_at: OffsetDateTime,
        reason: Option<CrlReason>,
        issuer_dn: &str,
        fresh_until: Option<OffsetDateTime>,
    ) -> CaStatus {
        match reason {
            Some(CrlReason::CertificateHold) => CaStatus::Held {
                source,
                held_at: revoked_at,
                fresh_until,
                issuer_dn: issuer_dn.to_owned(),
            },
            Some(CrlReason::RemoveFromCrl) => CaStatus::Good {
                source,
                fresh_until,
            },
            reason => CaStatus::Revoked {
                source,
                revoked_at,
                reason,
                issuer_dn: issuer_dn.to_owned(),
            },
        }
    }
}

/// The CRLReason codes of RFC 5280 §5.3.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrlReason {
    /// `unspecified`
    Unspecified,
    /// `keyCompromise`
    KeyCompromise,
    /// `cACompromise`
    CaCompromise,
    /// `affiliationChanged`
    AffiliationChanged,
    /// `superseded`
    Superseded,
    /// `cessationOfOperation`
    CessationOfOperation,
    /// `certificateHold`
    CertificateHold,
    /// `removeFromCRL`
    RemoveFromCrl,
    /// `privilegeWithdrawn`
    PrivilegeWithdrawn,
    /// `aACompromise`
    AaCompromise,
}

impl CrlReason {
    /// The RFC 5280 spelling, as stored (`keyCompromise`).
    pub fn name(&self) -> &'static str {
        match self {
            CrlReason::Unspecified => "unspecified",
            CrlReason::KeyCompromise => "keyCompromise",
            CrlReason::CaCompromise => "cACompromise",
            CrlReason::AffiliationChanged => "affiliationChanged",
            CrlReason::Superseded => "superseded",
            CrlReason::CessationOfOperation => "cessationOfOperation",
            CrlReason::CertificateHold => "certificateHold",
            CrlReason::RemoveFromCrl => "removeFromCRL",
            CrlReason::PrivilegeWithdrawn => "privilegeWithdrawn",
            CrlReason::AaCompromise => "aACompromise",
        }
    }
}

/// One source that gave no fresh answer, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// The source tried.
    pub source: Source,
    /// Why it gave no answer.
    pub why: NoAnswer,
}

/// Why a source gave no fresh answer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoAnswer {
    /// The source could not be reached.
    Unreachable,
    /// The source did not answer in time.
    Timeout,
    /// The answer was larger than allowed.
    TooLarge,
    /// The answer's signature did not verify.
    BadSignature,
    /// The answer was no longer fresh.
    Stale,
    /// The URL was refused before any request: not http or https, a redirect, or an address the
    /// guard refuses (loopback, private, link-local, unique-local, unspecified).
    Refused,
    /// The answer could not be parsed, or is not a successful basic OCSP response.
    Malformed,
    /// A valid answer that does not cover the certificate: OCSP `unknown`, no matching
    /// `SingleResponse`, or a CRL whose scope is not the full CRL of the issuer (delta, indirect,
    /// partitioned).
    NotCovered,
}

impl CrlReason {
    /// The reason a stored spelling names (`keyCompromise`).
    pub fn from_name(name: &str) -> Option<CrlReason> {
        ALL_REASONS.iter().find(|r| r.name() == name).cloned()
    }
}

const ALL_REASONS: [CrlReason; 10] = [
    CrlReason::Unspecified,
    CrlReason::KeyCompromise,
    CrlReason::CaCompromise,
    CrlReason::AffiliationChanged,
    CrlReason::Superseded,
    CrlReason::CessationOfOperation,
    CrlReason::CertificateHold,
    CrlReason::RemoveFromCrl,
    CrlReason::PrivilegeWithdrawn,
    CrlReason::AaCompromise,
];

impl From<x509_cert::ext::pkix::CrlReason> for CrlReason {
    fn from(r: x509_cert::ext::pkix::CrlReason) -> Self {
        use x509_cert::ext::pkix::CrlReason as X;
        match r {
            X::Unspecified => CrlReason::Unspecified,
            X::KeyCompromise => CrlReason::KeyCompromise,
            X::CaCompromise => CrlReason::CaCompromise,
            X::AffiliationChanged => CrlReason::AffiliationChanged,
            X::Superseded => CrlReason::Superseded,
            X::CessationOfOperation => CrlReason::CessationOfOperation,
            X::CertificateHold => CrlReason::CertificateHold,
            X::RemoveFromCRL => CrlReason::RemoveFromCrl,
            X::PrivilegeWithdrawn => CrlReason::PrivilegeWithdrawn,
            X::AaCompromise => CrlReason::AaCompromise,
        }
    }
}

/// A DER time as an `OffsetDateTime`.
pub(crate) fn to_offset(since_epoch: Duration) -> Result<OffsetDateTime, NoAnswer> {
    let secs = i64::try_from(since_epoch.as_secs()).map_err(|_| NoAnswer::Malformed)?;
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| NoAnswer::Malformed)
}

/// What a check needs of the issuing CA's certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuer {
    /// The DER of the issuer's subject name (OCSP issuerNameHash, CRL issuer).
    pub subject_der: Vec<u8>,
    /// The issuer's SubjectPublicKeyInfo DER (signatures, the memory cache key).
    pub spki_der: Vec<u8>,
    /// The issuer's public key bits (OCSP issuerKeyHash, ResponderID byKey).
    pub key_bits: Vec<u8>,
    /// The issuer's distinguished name (RFC 4514), as the revoke operation names it.
    pub dn: String,
}

impl Issuer {
    /// Reads the issuer's DER certificate.
    pub fn parse(issuer_der: &[u8]) -> Result<Issuer, CertError> {
        let cert = Certificate::from_der(issuer_der).map_err(|_| CertError::Malformed)?;
        let tbs = &cert.tbs_certificate;
        Ok(Issuer {
            subject_der: tbs.subject.to_der().map_err(|_| CertError::Malformed)?,
            spki_der: tbs
                .subject_public_key_info
                .to_der()
                .map_err(|_| CertError::Malformed)?,
            key_bits: tbs
                .subject_public_key_info
                .subject_public_key
                .raw_bytes()
                .to_vec(),
            dn: tbs.subject.to_string(),
        })
    }
}

/// A certificate to check: built from a presented certificate or from its stored inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationSubject {
    /// The key's fingerprint (the shared status row's key).
    pub fingerprint: Fingerprint,
    /// The certificate's serial number.
    pub serial: Vec<u8>,
    /// The issuing CA's certificate DER.
    pub issuer_der: Vec<u8>,
    /// OCSP responders from AIA (at most the first two are asked).
    pub ocsp_urls: Vec<Url>,
    /// CRL locations from CDP (at most the first two are fetched).
    pub crl_urls: Vec<Url>,
}

/// What the private `revocation_inputs` row holds: what a check needs when no certificate is
/// presented (the sweep, `check_bound`). Never published (Q-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationInputs {
    /// The key's fingerprint.
    pub fingerprint: Fingerprint,
    /// The identity the key is bound to (for `delete_user`).
    pub user_id: UserId,
    /// The certificate's serial number.
    pub serial: Vec<u8>,
    /// The issuing CA's certificate DER (a CA's, not a person's).
    pub issuer_der: Vec<u8>,
    /// Every OCSP responder URL of the certificate.
    pub ocsp_urls: Vec<String>,
    /// Every CRL URL of the certificate.
    pub crl_urls: Vec<String>,
    /// The certificate's notAfter.
    pub cert_not_after: OffsetDateTime,
    /// When the row was written.
    pub created_at: OffsetDateTime,
}

impl RevocationSubject {
    /// The subject of a presented certificate that chained to `issuer`.
    pub fn from_presented(cert: &ClientCert, issuer: &VerifiedIssuer) -> Self {
        RevocationSubject {
            fingerprint: cert.fingerprint,
            serial: cert.serial.clone(),
            issuer_der: issuer.issuer_der.clone(),
            ocsp_urls: cert.ocsp_urls.clone(),
            crl_urls: cert.crl_urls.clone(),
        }
    }

    /// The subject of a bound key, from its stored inputs.
    pub fn from_inputs(row: &RevocationInputs) -> Result<Self, CertError> {
        let urls = |list: &[String]| -> Result<Vec<Url>, CertError> {
            list.iter()
                .map(|u| Url::parse(u).map_err(|_| CertError::Malformed))
                .collect()
        };
        Issuer::parse(&row.issuer_der)?;
        Ok(RevocationSubject {
            fingerprint: row.fingerprint,
            serial: row.serial.clone(),
            issuer_der: row.issuer_der.clone(),
            ocsp_urls: urls(&row.ocsp_urls)?,
            crl_urls: urls(&row.crl_urls)?,
        })
    }
}

/// The status column of a `ca_status` row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowStatus {
    /// `good`
    Good,
    /// `revoked`
    Revoked,
    /// `unknown`
    Unknown,
}

impl RowStatus {
    /// The stored spelling.
    pub fn name(self) -> &'static str {
        match self {
            RowStatus::Good => "good",
            RowStatus::Revoked => "revoked",
            RowStatus::Unknown => "unknown",
        }
    }

    /// The status a stored spelling names.
    pub fn from_name(name: &str) -> Option<RowStatus> {
        match name {
            "good" => Some(RowStatus::Good),
            "revoked" => Some(RowStatus::Revoked),
            "unknown" => Some(RowStatus::Unknown),
            _ => None,
        }
    }
}

/// The last answer for a key, shared by every replica (the private `ca_status` row, without
/// `user_id`, which the store fills from `revocation_inputs`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaStatusRow {
    /// good, revoked or unknown.
    pub status: RowStatus,
    /// Where the answer came from; `None` for unknown.
    pub source: Option<Source>,
    /// When the check was made.
    pub checked_at: OffsetDateTime,
    /// Until when it may be reused; `None`: not reusable.
    pub fresh_until: Option<OffsetDateTime>,
    /// The CA's revocationTime, for revoked.
    pub revoked_at: Option<OffsetDateTime>,
    /// The CA's reason, for revoked, when it gave one.
    pub reason: Option<CrlReason>,
    /// The serial of the certificate the answer is about (FTR-011). The row is keyed by the
    /// key's fingerprint, and several certificates can share a key (a renewal), so an answer
    /// is reused only for the same serial. `None`: a row written before the column existed,
    /// never reused.
    pub serial: Option<Vec<u8>>,
}

impl CaStatusRow {
    /// The row recording `status` for the certificate with `subject_serial`, checked at
    /// `checked_at` and reusable until `fresh_until`.
    pub fn from_status(
        status: &CaStatus,
        subject_serial: &[u8],
        checked_at: OffsetDateTime,
        fresh_until: Option<OffsetDateTime>,
    ) -> CaStatusRow {
        let serial = Some(subject_serial.to_vec());
        match status {
            CaStatus::Good { source, .. } => CaStatusRow {
                status: RowStatus::Good,
                source: Some(source.clone()),
                checked_at,
                fresh_until,
                revoked_at: None,
                reason: None,
                serial,
            },
            CaStatus::Revoked {
                source,
                revoked_at,
                reason,
                ..
            } => CaStatusRow {
                status: RowStatus::Revoked,
                source: Some(source.clone()),
                checked_at,
                fresh_until,
                revoked_at: Some(*revoked_at),
                reason: reason.clone(),
                serial,
            },
            CaStatus::Held {
                source, held_at, ..
            } => CaStatusRow {
                status: RowStatus::Revoked,
                source: Some(source.clone()),
                checked_at,
                fresh_until,
                revoked_at: Some(*held_at),
                reason: Some(CrlReason::CertificateHold),
                serial,
            },
            CaStatus::Unknown { .. } => CaStatusRow {
                status: RowStatus::Unknown,
                source: None,
                checked_at,
                fresh_until: None,
                revoked_at: None,
                reason: None,
                serial,
            },
        }
    }

    /// The status the row records, if it is a reusable answer at `now` for the certificate
    /// with `serial`. A row about another certificate over the same key (or a legacy row with
    /// no serial) is never reused. `issuer_dn` fills a revoked answer's issuer.
    pub fn reusable_status(
        &self,
        now: OffsetDateTime,
        issuer_dn: &str,
        serial: &[u8],
    ) -> Option<CaStatus> {
        if self.serial.as_deref() != Some(serial) {
            return None;
        }
        if !cache::reusable(self.fresh_until, now) {
            return None;
        }
        match (self.status, &self.source, self.revoked_at) {
            (RowStatus::Good, Some(source), _) => Some(CaStatus::Good {
                source: source.clone(),
                fresh_until: self.fresh_until,
            }),
            (RowStatus::Revoked, Some(source), Some(revoked_at)) => Some(CaStatus::from_revoked(
                source.clone(),
                revoked_at,
                self.reason.clone(),
                issuer_dn,
                self.fresh_until,
            )),
            _ => None,
        }
    }
}

/// The shared status store is unreachable or failed; sigillr-private maps its errors into it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the shared revocation status is unavailable: {0}")]
pub struct SharedStatusError(pub String);

/// The `ca_status` rows, shared by every replica (implemented over the private store).
#[async_trait]
pub trait SharedStatus: Send + Sync {
    /// The last answer for `fp`.
    async fn load(&self, fp: &Fingerprint) -> Result<Option<CaStatusRow>, SharedStatusError>;
    /// Records the last answer for `fp`.
    async fn save(&self, fp: &Fingerprint, row: &CaStatusRow) -> Result<(), SharedStatusError>;
}

/// No shared store: every replica checks for itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoSharedStatus;

#[async_trait]
impl SharedStatus for NoSharedStatus {
    async fn load(&self, _: &Fingerprint) -> Result<Option<CaStatusRow>, SharedStatusError> {
        Ok(None)
    }

    async fn save(&self, _: &Fingerprint, _: &CaStatusRow) -> Result<(), SharedStatusError> {
        Ok(())
    }
}

#[cfg(any(test, feature = "test-support"))]
pub use memory::MemorySharedStatus;

#[cfg(any(test, feature = "test-support"))]
mod memory {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// Shared status rows in memory, for tests; can be told it is down.
    #[derive(Debug, Default)]
    pub struct MemorySharedStatus {
        rows: Mutex<HashMap<Fingerprint, CaStatusRow>>,
        down: AtomicBool,
    }

    impl MemorySharedStatus {
        /// An empty store.
        pub fn new() -> Arc<MemorySharedStatus> {
            Arc::new(MemorySharedStatus::default())
        }

        /// The row for `fp`.
        pub fn row(&self, fp: &Fingerprint) -> Option<CaStatusRow> {
            self.rows
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(fp)
                .cloned()
        }

        /// Makes every call fail (or succeed again).
        pub fn set_down(&self, down: bool) {
            self.down.store(down, Ordering::SeqCst);
        }

        fn up(&self) -> Result<(), SharedStatusError> {
            if self.down.load(Ordering::SeqCst) {
                Err(SharedStatusError("down".into()))
            } else {
                Ok(())
            }
        }
    }

    #[async_trait]
    impl SharedStatus for MemorySharedStatus {
        async fn load(&self, fp: &Fingerprint) -> Result<Option<CaStatusRow>, SharedStatusError> {
            self.up()?;
            Ok(self.row(fp))
        }

        async fn save(&self, fp: &Fingerprint, row: &CaStatusRow) -> Result<(), SharedStatusError> {
            self.up()?;
            self.rows
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(*fp, row.clone());
            Ok(())
        }
    }
}

/// At most this many OCSP responders and this many CRLs are tried per check.
const MAX_URLS_PER_SOURCE: usize = 2;
/// The memory cache holds at most this many answers.
const ANSWER_CACHE_ENTRIES: u64 = 100_000;

type AnswerKey = ([u8; 32], Vec<u8>);

/// Checks a CA-issued certificate's revocation status: the staple, the memory cache, the shared
/// cache, then OCSP, then the CRL. No fresh answer is [`CaStatus::Unknown`]; there is no
/// soft-fail.
pub struct RevocationChecker {
    cfg: RevocationConfig,
    fetch: Arc<dyn Fetch>,
    shared: Arc<dyn SharedStatus>,
    clock: Arc<dyn Clock>,
    answers: FreshCache<AnswerKey, CaStatus>,
    crls: FreshCache<String, Result<ParsedCrl, NoAnswer>>,
}

impl std::fmt::Debug for RevocationChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationChecker")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl RevocationChecker {
    /// A checker over `fetch` and `shared`, with `cfg`'s limits. `max_cache_age` above 1 hour is
    /// held to 1 hour.
    pub fn new(
        mut cfg: RevocationConfig,
        fetch: Arc<dyn Fetch>,
        shared: Arc<dyn SharedStatus>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        cfg.max_cache_age = cfg.max_cache_age.min(RevocationConfig::MAX_CACHE_AGE_BOUND);
        let age = cfg.max_cache_age.max(Duration::from_secs(1));
        RevocationChecker {
            answers: FreshCache::new(ANSWER_CACHE_ENTRIES, age),
            crls: FreshCache::weighted(
                cfg.crl_cache_bytes,
                age,
                |v: &Result<ParsedCrl, NoAnswer>| match v {
                    Ok(crl) => crl.weight(),
                    Err(_) => 1,
                },
            ),
            cfg,
            fetch,
            shared,
            clock,
        }
    }

    /// The status of `subject`, with the OCSP response the client stapled, if any.
    pub async fn check(&self, subject: &RevocationSubject, staple: Option<&[u8]>) -> CaStatus {
        let now = self.clock.now();
        let Ok(issuer) = Issuer::parse(&subject.issuer_der) else {
            tracing::warn!("revocation check: the issuer certificate does not parse");
            return CaStatus::Unknown {
                tried: vec![Attempt {
                    source: Source::Ocsp,
                    why: NoAnswer::Malformed,
                }],
            };
        };
        let fresh = self.freshness(now);
        let key: AnswerKey = (crypto::sha256(&issuer.spki_der), subject.serial.clone());
        let mut tried = Vec::new();

        // 1. The staple, verified exactly like a fetched response.
        if let Some(der) = staple {
            match ocsp::verify(der, &issuer, &subject.serial, fresh) {
                Ok(answer) => {
                    let (status, until) = self.status_of(answer, Source::Staple, &issuer, now);
                    self.answers
                        .put(key, Fresh::new(status.clone(), until), now)
                        .await;
                    self.save_shared(subject, &status, until, now).await;
                    self.count(&status);
                    return status;
                }
                Err(why) => {
                    tracing::debug!(?why, "stapled OCSP response ignored");
                    tried.push(Attempt {
                        source: Source::Staple,
                        why,
                    });
                }
            }
        }

        // 2. The memory cache.
        if let Some(hit) = self.answers.get(&key, now).await {
            return (*hit.value).clone();
        }

        // 3. The shared cache.
        match self.shared.load(&subject.fingerprint).await {
            Ok(Some(row)) => {
                if let Some(status) = row.reusable_status(now, &issuer.dn, &subject.serial) {
                    self.answers
                        .put(key, Fresh::new(status.clone(), row.fresh_until), now)
                        .await;
                    return status;
                }
            }
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "shared revocation status skipped"),
        }

        // 4 and 5. OCSP, then the CRL; concurrent checks of one certificate share the fetch.
        let got = self
            .answers
            .get_or_fetch(key, now, self.fetch_fresh(subject, &issuer, fresh, tried))
            .await;
        (*got.value).clone()
    }

    fn freshness(&self, now: OffsetDateTime) -> Freshness {
        Freshness {
            now,
            skew: self.cfg.skew,
            max_age: self.cfg.max_cache_age,
        }
    }

    fn status_of(
        &self,
        answer: OcspAnswer,
        source: Source,
        issuer: &Issuer,
        now: OffsetDateTime,
    ) -> (CaStatus, Option<OffsetDateTime>) {
        let until = cache::fresh_until(now, answer.next_update(), self.cfg.max_cache_age);
        let status = match answer {
            OcspAnswer::Good { .. } => CaStatus::Good {
                source,
                fresh_until: until,
            },
            OcspAnswer::Revoked {
                revoked_at, reason, ..
            } => CaStatus::from_revoked(source, revoked_at, reason, &issuer.dn, until),
        };
        (status, until)
    }

    async fn fetch_fresh(
        &self,
        subject: &RevocationSubject,
        issuer: &Issuer,
        fresh: Freshness,
        mut tried: Vec<Attempt>,
    ) -> Fresh<CaStatus> {
        let deadline = tokio::time::Instant::now() + self.cfg.total_timeout;
        let found = match self
            .try_ocsp(subject, issuer, fresh, deadline, &mut tried)
            .await
        {
            Some(found) => Some(found),
            None => {
                self.try_crl(subject, issuer, fresh, deadline, &mut tried)
                    .await
            }
        };
        let (status, until) = found.unwrap_or_else(|| {
            tracing::info!(attempts = ?tried, "no fresh revocation answer: unknown");
            (CaStatus::Unknown { tried }, None)
        });
        self.save_shared(subject, &status, until, fresh.now).await;
        self.count(&status);
        Fresh::new(status, until)
    }

    /// The time left for one request: the fetch timeout, or less if the check's total runs out.
    fn budget(&self, deadline: tokio::time::Instant) -> Option<Duration> {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        (!left.is_zero()).then(|| left.min(self.cfg.fetch_timeout))
    }

    async fn try_ocsp(
        &self,
        subject: &RevocationSubject,
        issuer: &Issuer,
        fresh: Freshness,
        deadline: tokio::time::Instant,
        tried: &mut Vec<Attempt>,
    ) -> Option<(CaStatus, Option<OffsetDateTime>)> {
        let attempt = |why| Attempt {
            source: Source::Ocsp,
            why,
        };
        let request = match ocsp::request(issuer, &subject.serial) {
            Ok(r) => r,
            Err(why) => {
                tried.push(attempt(why));
                return None;
            }
        };
        for url in subject.ocsp_urls.iter().take(MAX_URLS_PER_SOURCE) {
            let Some(budget) = self.budget(deadline) else {
                tried.push(attempt(NoAnswer::Timeout));
                continue;
            };
            let body = match tokio::time::timeout(
                budget,
                self.fetch.post_ocsp(url, request.clone()),
            )
            .await
            {
                Err(_) => Err(NoAnswer::Timeout),
                Ok(Err(e)) => Err(e.no_answer()),
                Ok(Ok(body)) => Ok(body),
            };
            match body.and_then(|b| ocsp::verify(&b, issuer, &subject.serial, fresh)) {
                Ok(answer) => return Some(self.status_of(answer, Source::Ocsp, issuer, fresh.now)),
                Err(why) => tried.push(attempt(why)),
            }
        }
        None
    }

    async fn try_crl(
        &self,
        subject: &RevocationSubject,
        issuer: &Issuer,
        fresh: Freshness,
        deadline: tokio::time::Instant,
        tried: &mut Vec<Attempt>,
    ) -> Option<(CaStatus, Option<OffsetDateTime>)> {
        for url in subject.crl_urls.iter().take(MAX_URLS_PER_SOURCE) {
            let entry = self
                .crls
                .get_or_fetch(
                    url.to_string(),
                    fresh.now,
                    self.fetch_crl(url, issuer, fresh, deadline),
                )
                .await;
            match &*entry.value {
                Ok(crl) => {
                    let status = match crl.lookup(&subject.serial) {
                        None => CaStatus::Good {
                            source: Source::Crl,
                            fresh_until: entry.fresh_until,
                        },
                        Some(e) => CaStatus::from_revoked(
                            Source::Crl,
                            e.revoked_at,
                            e.reason.clone(),
                            &issuer.dn,
                            entry.fresh_until,
                        ),
                    };
                    return Some((status, entry.fresh_until));
                }
                Err(why) => tried.push(Attempt {
                    source: Source::Crl,
                    why: why.clone(),
                }),
            }
        }
        None
    }

    async fn fetch_crl(
        &self,
        url: &Url,
        issuer: &Issuer,
        fresh: Freshness,
        deadline: tokio::time::Instant,
    ) -> Fresh<Result<ParsedCrl, NoAnswer>> {
        let Some(budget) = self.budget(deadline) else {
            return Fresh::new(Err(NoAnswer::Timeout), None);
        };
        let body = match tokio::time::timeout(budget, self.fetch.get_crl(url)).await {
            Err(_) => Err(NoAnswer::Timeout),
            Ok(Err(e)) => Err(e.no_answer()),
            Ok(Ok(body)) => Ok(body),
        };
        match body.and_then(|b| crl::verify(&b, issuer, fresh)) {
            Ok(parsed) => {
                let until =
                    cache::fresh_until(fresh.now, Some(parsed.next_update), self.cfg.max_cache_age);
                Fresh::new(Ok(parsed), until)
            }
            Err(why) => Fresh::new(Err(why), None),
        }
    }

    /// Writes the `ca_status` row; a failure is logged and does not change the answer.
    async fn save_shared(
        &self,
        subject: &RevocationSubject,
        status: &CaStatus,
        until: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) {
        let row = CaStatusRow::from_status(status, &subject.serial, now, until);
        if let Err(e) = self.shared.save(&subject.fingerprint, &row).await {
            tracing::warn!(error = %e, "shared revocation status not written");
        }
    }

    fn count(&self, status: &CaStatus) {
        let (source, result) = match status {
            CaStatus::Good { source, .. } => (source.name(), "good"),
            CaStatus::Revoked { source, .. } => (source.name(), "revoked"),
            CaStatus::Unknown { .. } => ("none", "unknown"),
            CaStatus::Held { source, .. } => (source.name(), "held"),
        };
        tracing::info!(
            target: "sigillr_revocation_checks_total",
            source,
            result,
            "revocation check"
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use sigillr_model::FixedClock;
    use time::format_description::well_known::Rfc3339;

    use super::fetch::{FetchError, FetchKind, FixtureFetch};
    use super::*;
    use crate::cert::tests::{cert_der, chain, fixture};
    use crate::parse_client_cert;

    pub(crate) const OCSP_URL: &str = "http://ocsp.sigillr-test.invalid/";
    pub(crate) const CRL_URL: &str = "http://crl.sigillr-test.invalid/int.crl";
    const OCSP_HOST: &str = "ocsp.sigillr-test.invalid";
    const CRL_HOST: &str = "crl.sigillr-test.invalid";

    /// The fixture epoch: the OCSP responses' thisUpdate.
    pub(crate) fn epoch() -> OffsetDateTime {
        let text = std::fs::read_to_string(fixture("revocation.epoch")).expect("epoch");
        OffsetDateTime::parse(text.trim(), &Rfc3339).expect("RFC 3339 epoch")
    }

    pub(crate) fn fixture_bytes(name: &str) -> Vec<u8> {
        std::fs::read(fixture(name)).expect("fixture")
    }

    pub(crate) fn cert_der_of(name: &str) -> Vec<u8> {
        cert_der(name).to_vec()
    }

    pub(crate) fn int_issuer() -> Issuer {
        Issuer::parse(&cert_der_of("int")).expect("int parses")
    }

    pub(crate) fn serial_of(name: &str) -> Vec<u8> {
        parse_client_cert(&chain(name)).expect("leaf").serial
    }

    pub(crate) fn subject(name: &str) -> RevocationSubject {
        let cert = parse_client_cert(&chain(name)).expect("leaf");
        let issuer = VerifiedIssuer {
            issuer_der: cert_der_of("int"),
            path_der: vec![cert_der_of("int"), cert_der_of("root")],
            origin: crate::trust::AnchorOrigin::Operator,
        };
        RevocationSubject::from_presented(&cert, &issuer)
    }

    /// The fixture responder: each leaf's own OCSP response, and int.crl.
    pub(crate) fn serving() -> Arc<FixtureFetch> {
        let f = FixtureFetch::new();
        for (leaf, resp) in [
            ("ca_good", "ocsp_good_ca_good.der"),
            ("ca_revoked", "ocsp_revoked_ca_revoked.der"),
            ("ca_unknown", "ocsp_unknown_ca_unknown.der"),
        ] {
            f.serve_ocsp_for(OCSP_URL, &serial_of(leaf), fixture_bytes(resp));
        }
        f.serve(CRL_URL, fixture_bytes("int.crl"));
        f
    }

    pub(crate) fn checker_at(
        fetch: Arc<dyn Fetch>,
        shared: Arc<dyn SharedStatus>,
    ) -> (RevocationChecker, Arc<FixedClock>) {
        let clock = FixedClock::new(epoch() + time::Duration::minutes(1));
        let checker = RevocationChecker::new(
            RevocationConfig::default(),
            fetch,
            shared,
            Arc::clone(&clock) as Arc<dyn Clock>,
        );
        (checker, clock)
    }

    #[test]
    fn crl_reason_names_follow_rfc_5280() {
        assert_eq!(CrlReason::KeyCompromise.name(), "keyCompromise");
        assert_eq!(CrlReason::CaCompromise.name(), "cACompromise");
        assert_eq!(CrlReason::RemoveFromCrl.name(), "removeFromCRL");
        assert_eq!(CrlReason::AaCompromise.name(), "aACompromise");
        for r in ALL_REASONS {
            assert_eq!(CrlReason::from_name(r.name()), Some(r.clone()));
        }
        assert_eq!(CrlReason::from_name("holder"), None);
    }

    #[test]
    fn defaults_follow_the_configuration_table() {
        let c = RevocationConfig::default();
        assert_eq!(c.max_cache_age, Duration::from_secs(3600));
        assert_eq!(c.skew, Duration::from_secs(300));
        assert_eq!(c.fetch_timeout, Duration::from_secs(3));
        assert_eq!(c.total_timeout, Duration::from_secs(6));
        assert_eq!(c.ocsp_max_bytes, 64 * 1024);
        assert_eq!(c.crl_max_bytes, 20 * 1024 * 1024);
        assert_eq!(c.crl_cache_bytes, 64 * 1024 * 1024);
        assert!(!c.allow_private_addresses);
    }

    #[test]
    fn subject_from_inputs_matches_the_presented_one() {
        let presented = subject("ca_good");
        let row = RevocationInputs {
            fingerprint: presented.fingerprint,
            user_id: UserId::from_registry("alice").expect("user id"),
            serial: presented.serial.clone(),
            issuer_der: presented.issuer_der.clone(),
            ocsp_urls: presented.ocsp_urls.iter().map(Url::to_string).collect(),
            crl_urls: presented.crl_urls.iter().map(Url::to_string).collect(),
            cert_not_after: epoch(),
            created_at: epoch(),
        };
        assert_eq!(RevocationSubject::from_inputs(&row).unwrap(), presented);
        let bad = RevocationInputs {
            ocsp_urls: vec!["not a url".into()],
            ..row
        };
        assert_eq!(
            RevocationSubject::from_inputs(&bad),
            Err(CertError::Malformed)
        );
    }

    /// The checker half of R-1's order (the login-level test is `ocsp_checked_then_crl` in
    /// `crates/sigillr/tests/all/ca_revocation.rs`, T6).
    #[tokio::test]
    async fn checker_asks_ocsp_first_then_the_crl() {
        // (a) OCSP answers good: one OCSP call.
        let f = serving();
        let (c, _) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        let st = c.check(&subject("ca_good"), None).await;
        assert!(matches!(
            st,
            CaStatus::Good {
                source: Source::Ocsp,
                fresh_until: Some(_)
            }
        ));
        assert_eq!(f.kinds(), vec![FetchKind::Ocsp]);

        // (b) The OCSP host down: OCSP, then the CRL, which says good.
        let f = serving();
        f.set_down(OCSP_HOST, true);
        let (c, _) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        let st = c.check(&subject("ca_good"), None).await;
        assert!(matches!(
            st,
            CaStatus::Good {
                source: Source::Crl,
                ..
            }
        ));
        assert_eq!(f.kinds(), vec![FetchKind::Ocsp, FetchKind::Crl]);

        // (c) OCSP answers unknown for ca_unknown: the CRL is consulted next.
        let f = serving();
        let (c, _) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        let st = c.check(&subject("ca_unknown"), None).await;
        assert!(matches!(
            st,
            CaStatus::Good {
                source: Source::Crl,
                ..
            }
        ));
        assert_eq!(f.kinds(), vec![FetchKind::Ocsp, FetchKind::Crl]);

        // (d) A delegated responder's answer is accepted.
        let f = FixtureFetch::new();
        f.serve(OCSP_URL, fixture_bytes("ocsp_good_ca_good_delegated.der"));
        let (c, _) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        let st = c.check(&subject("ca_good"), None).await;
        assert!(matches!(
            st,
            CaStatus::Good {
                source: Source::Ocsp,
                ..
            }
        ));
        assert_eq!(f.kinds(), vec![FetchKind::Ocsp]);
    }

    #[tokio::test]
    async fn revoked_answers_name_the_issuer_and_reason() {
        let f = serving();
        let (c, _) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        let st = c.check(&subject("ca_revoked"), None).await;
        let CaStatus::Revoked {
            source,
            revoked_at,
            reason,
            issuer_dn,
        } = st
        else {
            panic!("revoked expected, got {st:?}");
        };
        assert_eq!(source, Source::Ocsp);
        assert_eq!(revoked_at, time::macros::datetime!(2026-06-01 00:00 UTC));
        assert_eq!(reason, Some(CrlReason::KeyCompromise));
        assert_eq!(
            Some(issuer_dn),
            parse_client_cert(&chain("ca_revoked")).unwrap().issuer_dn
        );

        // The same from the CRL when OCSP is down.
        let f = serving();
        f.set_down(OCSP_HOST, true);
        let (c, _) = checker_at(f, Arc::new(NoSharedStatus));
        assert!(matches!(
            c.check(&subject("ca_revoked"), None).await,
            CaStatus::Revoked {
                source: Source::Crl,
                reason: Some(CrlReason::KeyCompromise),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn no_fresh_answer_is_unknown_with_every_attempt() {
        // Both hosts down.
        let f = serving();
        f.set_down(OCSP_HOST, true);
        f.set_down(CRL_HOST, true);
        let shared = MemorySharedStatus::new();
        let (c, _) = checker_at(f, shared.clone());
        let s = subject("ca_good");
        assert_eq!(
            c.check(&s, None).await,
            CaStatus::Unknown {
                tried: vec![
                    Attempt {
                        source: Source::Ocsp,
                        why: NoAnswer::Unreachable
                    },
                    Attempt {
                        source: Source::Crl,
                        why: NoAnswer::Unreachable
                    },
                ]
            }
        );
        let row = shared.row(&s.fingerprint).expect("ca_status written");
        assert_eq!(row.status, RowStatus::Unknown);
        assert_eq!(row.fresh_until, None);

        // OCSP down and only the stale CRL served.
        let f = FixtureFetch::new();
        f.serve(CRL_URL, fixture_bytes("int_stale.crl"));
        let (c, _) = checker_at(f, Arc::new(NoSharedStatus));
        assert!(matches!(
            c.check(&subject("ca_good"), None).await,
            CaStatus::Unknown { tried } if tried[1] == Attempt { source: Source::Crl, why: NoAnswer::Stale }
        ));

        // A response signed by an unrelated key, and no CRL.
        let f = FixtureFetch::new();
        f.serve(OCSP_URL, fixture_bytes("ocsp_good_ca_good_unrelated.der"));
        let (c, _) = checker_at(f, Arc::new(NoSharedStatus));
        assert!(matches!(
            c.check(&subject("ca_good"), None).await,
            CaStatus::Unknown { tried } if tried[0] == Attempt { source: Source::Ocsp, why: NoAnswer::BadSignature }
        ));
    }

    #[tokio::test]
    async fn a_valid_staple_is_the_answer_and_another_serials_is_ignored() {
        let f = FixtureFetch::new();
        let (c, _) = checker_at(f.clone(), Arc::new(NoSharedStatus));
        let staple = fixture_bytes("ocsp_good_ca_good.der");
        assert!(matches!(
            c.check(&subject("ca_good"), Some(&staple)).await,
            CaStatus::Good {
                source: Source::Staple,
                ..
            }
        ));
        assert!(f.calls().is_empty(), "a staple needs no fetch");
        // ca_good's staple presented with ca_revoked: ignored, and the hosts are down.
        let st = c.check(&subject("ca_revoked"), Some(&staple)).await;
        assert!(matches!(
            st,
            CaStatus::Unknown { tried } if tried[0] == Attempt { source: Source::Staple, why: NoAnswer::NotCovered }
        ));
    }

    #[tokio::test]
    async fn the_shared_row_spares_other_replicas_a_fetch() {
        let shared = MemorySharedStatus::new();
        let f = serving();
        let (one, _) = checker_at(f.clone(), shared.clone());
        let (two, _) = checker_at(f.clone(), shared.clone());
        let s = subject("ca_good");
        one.check(&s, None).await;
        let again = two.check(&s, None).await;
        assert!(matches!(
            again,
            CaStatus::Good {
                source: Source::Ocsp,
                ..
            }
        ));
        assert_eq!(f.kinds(), vec![FetchKind::Ocsp], "replica two used the row");

        // The shared store down: the check fetches directly, and the answer stands.
        shared.set_down(true);
        let f = serving();
        let (three, _) = checker_at(f.clone(), shared);
        assert!(matches!(three.check(&s, None).await, CaStatus::Good { .. }));
        assert_eq!(f.kinds(), vec![FetchKind::Ocsp]);
    }

    #[tokio::test]
    async fn shared_status_reused_only_for_same_serial() {
        // FTR-011 T1: a row saved for one certificate is not another certificate's answer,
        // even over the same key (a renewal keeps the key and changes the serial).
        let shared = MemorySharedStatus::new();
        let f = serving();
        let (one, _) = checker_at(f.clone(), shared.clone());
        let a = subject("ca_good");
        one.check(&a, None).await;
        let row = shared.row(&a.fingerprint).expect("ca_status written");
        assert_eq!(row.serial.as_deref(), Some(a.serial.as_slice()));

        let mut b = a.clone();
        b.serial.push(0x01);
        let now = row.checked_at;
        assert!(row.reusable_status(now, "CN=x", &a.serial).is_some());
        assert!(
            row.reusable_status(now, "CN=x", &b.serial).is_none(),
            "another serial's answer is not reused"
        );
        let legacy = CaStatusRow {
            serial: None,
            ..row.clone()
        };
        assert!(
            legacy.reusable_status(now, "CN=x", &a.serial).is_none(),
            "a row with no serial is never reused"
        );

        // Through the checker: the old certificate over a key is revoked, and the new one over
        // the same key (same fingerprint, another serial) is good. Replica two must ask the CA
        // and not reuse the old certificate's "revoked".
        let shared = MemorySharedStatus::new();
        let f = serving();
        let old = subject("ca_revoked");
        let mut new = subject("ca_good");
        new.fingerprint = old.fingerprint;
        let (one, _) = checker_at(f.clone(), shared.clone());
        assert!(matches!(
            one.check(&old, None).await,
            CaStatus::Revoked { .. }
        ));
        let (two, _) = checker_at(f.clone(), shared.clone());
        assert!(
            matches!(two.check(&new, None).await, CaStatus::Good { .. }),
            "the new certificate's own answer, not the old one's"
        );
        let row = shared.row(&old.fingerprint).expect("ca_status written");
        assert_eq!(row.serial.as_deref(), Some(new.serial.as_slice()));
    }

    /// A fetcher that never answers.
    struct Hang;

    #[async_trait]
    impl Fetch for Hang {
        async fn post_ocsp(&self, _: &Url, _: Vec<u8>) -> Result<Vec<u8>, FetchError> {
            std::future::pending().await
        }
        async fn get_crl(&self, _: &Url) -> Result<Vec<u8>, FetchError> {
            std::future::pending().await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_hanging_responder_times_out_within_the_total() {
        let (c, _) = checker_at(Arc::new(Hang), Arc::new(NoSharedStatus));
        let started = tokio::time::Instant::now();
        let st = c.check(&subject("ca_good"), None).await;
        let took = started.elapsed();
        assert_eq!(
            st,
            CaStatus::Unknown {
                tried: vec![
                    Attempt {
                        source: Source::Ocsp,
                        why: NoAnswer::Timeout
                    },
                    Attempt {
                        source: Source::Crl,
                        why: NoAnswer::Timeout
                    },
                ]
            }
        );
        assert!(took <= Duration::from_secs(6), "{took:?}");
    }

    /// Counts OCSP calls, slowly, so concurrent checks overlap.
    struct Slow {
        inner: Arc<FixtureFetch>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl Fetch for Slow {
        async fn post_ocsp(&self, url: &Url, body: Vec<u8>) -> Result<Vec<u8>, FetchError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.inner.post_ocsp(url, body).await
        }
        async fn get_crl(&self, url: &Url) -> Result<Vec<u8>, FetchError> {
            self.inner.get_crl(url).await
        }
    }

    #[tokio::test]
    async fn concurrent_checks_of_one_certificate_share_one_fetch() {
        let slow = Arc::new(Slow {
            inner: serving(),
            calls: AtomicUsize::new(0),
        });
        let (c, _) = checker_at(slow.clone(), Arc::new(NoSharedStatus));
        let c = Arc::new(c);
        let s = subject("ca_good");
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let c = Arc::clone(&c);
            let s = s.clone();
            tasks.push(tokio::spawn(async move { c.check(&s, None).await }));
        }
        for t in tasks {
            assert!(matches!(t.await.unwrap(), CaStatus::Good { .. }));
        }
        assert_eq!(slow.calls.load(Ordering::SeqCst), 1);
    }

    /// A checker whose only source is a CRL at [`CRL_URL`] listing `subject`'s serial with
    /// `reason`, already in the CRL cache (FTR-013).
    async fn crl_listing(
        subject: &RevocationSubject,
        reason: Option<CrlReason>,
    ) -> (RevocationChecker, RevocationSubject) {
        let (c, clock) = checker_at(FixtureFetch::new(), Arc::new(NoSharedStatus));
        let now = clock.now();
        let parsed = crl::ParsedCrl::from_entries(
            [(
                subject.serial.clone(),
                crl::RevokedEntry {
                    revoked_at: epoch(),
                    reason,
                },
            )],
            epoch(),
            now + time::Duration::hours(1),
        );
        c.crls
            .put(
                CRL_URL.to_owned(),
                Fresh::new(Ok(parsed), Some(now + time::Duration::minutes(30))),
                now,
            )
            .await;
        let mut only_crl = subject.clone();
        only_crl.ocsp_urls.clear();
        only_crl.crl_urls = vec![Url::parse(CRL_URL).expect("url")];
        (c, only_crl)
    }

    fn ocsp_revoked(reason: Option<CrlReason>) -> OcspAnswer {
        OcspAnswer::Revoked {
            this_update: epoch(),
            next_update: Some(epoch() + time::Duration::hours(1)),
            revoked_at: epoch(),
            reason,
        }
    }

    /// FTR-013 R-1: a certificateHold, by OCSP or in a CRL, is `Held`, not `Revoked`; any other
    /// reason stays final.
    #[tokio::test]
    async fn certificate_hold_is_held_not_revoked() {
        let (c, clock) = checker_at(FixtureFetch::new(), Arc::new(NoSharedStatus));
        let issuer = int_issuer();
        let (st, _) = c.status_of(
            ocsp_revoked(Some(CrlReason::CertificateHold)),
            Source::Ocsp,
            &issuer,
            clock.now(),
        );
        assert!(
            matches!(&st, CaStatus::Held { source: Source::Ocsp, held_at, fresh_until: Some(_), issuer_dn }
                if *held_at == epoch() && *issuer_dn == issuer.dn),
            "{st:?}"
        );
        let (st, _) = c.status_of(
            ocsp_revoked(Some(CrlReason::KeyCompromise)),
            Source::Staple,
            &issuer,
            clock.now(),
        );
        assert!(
            matches!(
                &st,
                CaStatus::Revoked {
                    reason: Some(CrlReason::KeyCompromise),
                    ..
                }
            ),
            "{st:?}"
        );
        let (st, _) = c.status_of(ocsp_revoked(None), Source::Ocsp, &issuer, clock.now());
        assert!(
            matches!(&st, CaStatus::Revoked { reason: None, .. }),
            "{st:?}"
        );

        let s = subject("ca_good");
        let (c, only_crl) = crl_listing(&s, Some(CrlReason::CertificateHold)).await;
        let st = c.check(&only_crl, None).await;
        assert!(
            matches!(
                &st,
                CaStatus::Held {
                    source: Source::Crl,
                    fresh_until: Some(_),
                    ..
                }
            ),
            "{st:?}"
        );
        let (c, only_crl) = crl_listing(&s, Some(CrlReason::Superseded)).await;
        let st = c.check(&only_crl, None).await;
        assert!(
            matches!(
                &st,
                CaStatus::Revoked {
                    source: Source::Crl,
                    reason: Some(CrlReason::Superseded),
                    ..
                }
            ),
            "{st:?}"
        );
    }

    /// FTR-013 R-2: removeFromCRL means the hold was lifted: `Good`, by OCSP or in a CRL.
    #[tokio::test]
    async fn remove_from_crl_is_good() {
        let (c, clock) = checker_at(FixtureFetch::new(), Arc::new(NoSharedStatus));
        let (st, until) = c.status_of(
            ocsp_revoked(Some(CrlReason::RemoveFromCrl)),
            Source::Ocsp,
            &int_issuer(),
            clock.now(),
        );
        assert_eq!(
            st,
            CaStatus::Good {
                source: Source::Ocsp,
                fresh_until: until
            }
        );
        let s = subject("ca_good");
        let (c, only_crl) = crl_listing(&s, Some(CrlReason::RemoveFromCrl)).await;
        let st = c.check(&only_crl, None).await;
        assert!(
            matches!(
                &st,
                CaStatus::Good {
                    source: Source::Crl,
                    fresh_until: Some(_)
                }
            ),
            "{st:?}"
        );
    }

    /// FTR-013: a hold is stored as `revoked` with reason certificateHold, and read back as
    /// `Held`, not `Revoked`.
    #[test]
    fn held_row_round_trips_as_held() {
        let now = epoch();
        let until = Some(now + time::Duration::minutes(30));
        let held = CaStatus::Held {
            source: Source::Crl,
            held_at: now - time::Duration::days(1),
            fresh_until: until,
            issuer_dn: "CN=Int".into(),
        };
        let row = CaStatusRow::from_status(&held, b"\x01\x02", now, until);
        assert_eq!(row.status, RowStatus::Revoked);
        assert_eq!(row.reason, Some(CrlReason::CertificateHold));
        assert_eq!(row.revoked_at, Some(now - time::Duration::days(1)));
        assert_eq!(row.reusable_status(now, "CN=Int", b"\x01\x02"), Some(held));
        assert_eq!(
            row.reusable_status(now, "CN=Int", b"\x09"),
            None,
            "another serial's hold is not reused"
        );
    }
}

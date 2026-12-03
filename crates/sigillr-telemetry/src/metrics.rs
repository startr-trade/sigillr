//! The instruments and [`Metrics`], the only handle the other crates record through.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use opentelemetry::KeyValue;
use opentelemetry::metrics::{Counter, Gauge, Histogram, Meter, ObservableGauge};

use crate::labels::DomainProofOutcome;
use crate::labels::ResolveOutcome;
use crate::labels::{
    ACTIVE, BY, CLASS, CheckResult, CheckSource, CommitResult, DidKeyKind, DidOutcome,
    DisableEvent, EVENT, HoldEvent, KEY, KIND, KeyBindOutcome, KmsOperation, LogoutResult,
    LookupKey, LookupResult, Nip05Result, OPERATION, OUTCOME, RESULT, RateClass, RecoveryResult,
    RegistrationOutcome, RevokedBy, SOURCE, SigningKeyKind, TokenKind, active_as_str,
};
use crate::labels::{
    DATABASE, HOST, HostKind, PoolDatabase, ROUTE, RouteGroup, STATE, STATUS, StatusClass,
};
use crate::labels::{PackStored, STORED};

/// `sigillr.registrations` (`sigillr_registrations_total`).
pub const REGISTRATIONS: &str = "sigillr.registrations";
/// `sigillr.revocations` (`sigillr_revocations_total`).
pub const REVOCATIONS: &str = "sigillr.revocations";
/// `sigillr.lookups` (`sigillr_lookups_total`).
pub const LOOKUPS: &str = "sigillr.lookups";
/// `sigillr.logout.deliveries` (`sigillr_logout_deliveries_total`).
pub const LOGOUT_DELIVERIES: &str = "sigillr.logout.deliveries";
/// `sigillr.introspection` (`sigillr_introspection_total`).
pub const INTROSPECTION: &str = "sigillr.introspection";
/// `sigillr.token.revocations` (`sigillr_token_revocations_total`).
pub const TOKEN_REVOCATIONS: &str = "sigillr.token.revocations";
/// `sigillr.2fa.renewals` (`sigillr_2fa_renewals_total`).
pub const SECOND_FACTOR_RENEWALS: &str = "sigillr.2fa.renewals";
/// `sigillr.index.rebuild.duration` (`sigillr_index_rebuild_duration_seconds`).
pub const INDEX_REBUILD_DURATION: &str = "sigillr.index.rebuild.duration";
/// `sigillr.index.rebuild.last_success` (`sigillr_index_rebuild_last_success_seconds`).
pub const INDEX_REBUILD_LAST_SUCCESS: &str = "sigillr.index.rebuild.last_success";
/// `sigillr.index.build.identities_done` (`sigillr_index_build_identities_done`), FTR-024: the
/// identities the running full index build has written.
pub const INDEX_BUILD_DONE: &str = "sigillr.index.build.identities_done";
/// `sigillr.index.build.identities_total` (`sigillr_index_build_identities_total`), FTR-024: the
/// identities the running full index build will write.
pub const INDEX_BUILD_TOTAL: &str = "sigillr.index.build.identities_total";
/// `sigillr.revocation.checks` (`sigillr_revocation_checks_total`).
pub const REVOCATION_CHECKS: &str = "sigillr.revocation.checks";
/// `sigillr.ca_status.unknown_keys` (`sigillr_ca_status_unknown_keys`).
pub const CA_STATUS_UNKNOWN_KEYS: &str = "sigillr.ca_status.unknown_keys";
/// `sigillr.ca.held_keys` (`sigillr_ca_held_keys`), FTR-013.
pub const CA_HELD_KEYS: &str = "sigillr.ca.held_keys";
/// `sigillr.ca.hold_events` (`sigillr_ca_hold_events_total`), FTR-013.
pub const CA_HOLD_EVENTS: &str = "sigillr.ca.hold_events";
/// `sigillr.disable.events` (`sigillr_disable_events_total`), FEAT-036.
pub const DISABLE_EVENTS: &str = "sigillr.disable.events";
/// `sigillr.disable.pending` (`sigillr_disable_pending`), FEAT-036.
pub const DISABLE_PENDING: &str = "sigillr.disable.pending";
/// `sigillr.disable.overdue` (`sigillr_disable_overdue_seconds`), FEAT-036.
pub const DISABLE_OVERDUE: &str = "sigillr.disable.overdue";
/// `sigillr.disable.purge_failures` (`sigillr_disable_purge_failures_total`), FEAT-036.
pub const DISABLE_PURGE_FAILURES: &str = "sigillr.disable.purge_failures";
/// `sigillr.kms.errors` (`sigillr_kms_errors_total`).
pub const KMS_ERRORS: &str = "sigillr.kms.errors";
/// `sigillr.recoveries` (`sigillr_recoveries_total`).
pub const RECOVERIES: &str = "sigillr.recoveries";
/// `sigillr.key.bind` (`sigillr_key_bind_total`), FEAT-041.
pub const KEY_BINDS: &str = "sigillr.key.bind";
/// `sigillr.sigstore.resolve` (`sigillr_sigstore_resolve_total`), FEAT-043.
pub const SIGSTORE_RESOLVE: &str = "sigillr.sigstore.resolve";
/// `sigillr.key.challenge` (`sigillr_key_challenge_total`), FEAT-041.
pub const KEY_CHALLENGES: &str = "sigillr.key.challenge";
/// `sigillr.audit.spool_bytes` (`sigillr_audit_spool_bytes`), FTR-001.
pub const AUDIT_SPOOL_BYTES: &str = "sigillr.audit.spool_bytes";
/// `sigillr.audit.oldest_unuploaded_age` (`sigillr_audit_oldest_unuploaded_age_seconds`), FTR-001.
pub const AUDIT_OLDEST_UNUPLOADED_AGE: &str = "sigillr.audit.oldest_unuploaded_age";
/// `sigillr.registry.verified` (`sigillr_registry_verified`): 1 verified, 0 not (DEF-007).
pub const REGISTRY_VERIFIED: &str = "sigillr.registry.verified";
/// `sigillr.registry.rehash.duration` (`sigillr_registry_rehash_duration_seconds`), DEF-007.
pub const REGISTRY_REHASH_DURATION: &str = "sigillr.registry.rehash.duration";
/// `sigillr.registry.rehash.last_success_timestamp`
/// (`sigillr_registry_rehash_last_success_timestamp_seconds`, unix seconds), DEF-007.
pub const REGISTRY_REHASH_LAST_SUCCESS: &str = "sigillr.registry.rehash.last_success_timestamp";
/// `sigillr.registry.loose_objects` (`sigillr_registry_loose_objects`), DEF-026.
pub const REGISTRY_LOOSE_OBJECTS: &str = "sigillr.registry.loose_objects";
/// `sigillr.registry.packs` (`sigillr_registry_packs`), DEF-026.
pub const REGISTRY_PACKS: &str = "sigillr.registry.packs";
/// `sigillr.registry.disk_bytes` (`sigillr_registry_disk_bytes`), DEF-026.
pub const REGISTRY_DISK_BYTES: &str = "sigillr.registry.disk_bytes";
/// `sigillr.registry.pack.duration` (`sigillr_registry_pack_duration_seconds`), DEF-026.
pub const REGISTRY_PACK_DURATION: &str = "sigillr.registry.pack.duration";
/// `sigillr.registry.pack.last_success_timestamp`
/// (`sigillr_registry_pack_last_success_timestamp_seconds`, unix seconds), DEF-026.
pub const REGISTRY_PACK_LAST_SUCCESS: &str = "sigillr.registry.pack.last_success_timestamp";
/// `sigillr.registry.pack.failures` (`sigillr_registry_pack_failures_total`), DEF-026.
pub const REGISTRY_PACK_FAILURES: &str = "sigillr.registry.pack.failures";
/// `sigillr.registry.pack.objects` (`sigillr_registry_pack_objects_total`, label `stored` =
/// `delta` | `full`), FTR-025: the objects packing passes wrote, by how each was stored.
pub const REGISTRY_PACK_OBJECTS: &str = "sigillr.registry.pack.objects";
/// `sigillr.mirror.sync_failures` (`sigillr_mirror_sync_failures_total`), FTR-002: a mirror's
/// in-process sync attempts that failed.
pub const MIRROR_SYNC_FAILURES: &str = "sigillr.mirror.sync_failures";
/// `sigillr.registry.commit.sync_duration` (`sigillr_registry_commit_sync_duration_seconds`,
/// histogram), DEF-026: the time a registry commit spent inside its syncs.
pub const REGISTRY_COMMIT_SYNC_DURATION: &str = "sigillr.registry.commit.sync_duration";
/// The bucket boundaries of [`REGISTRY_COMMIT_SYNC_DURATION`], in seconds.
pub const REGISTRY_COMMIT_SYNC_BOUNDARIES: [f64; 10] =
    [0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0];
/// `sigillr.ratelimit.refused` (`sigillr_ratelimit_refused_total`), FEAT-048.
pub const RATELIMIT_REFUSED: &str = "sigillr.ratelimit.refused";
/// `sigillr.reports` (`sigillr_reports_total`), FEAT-048.
pub const REPORTS: &str = "sigillr.reports";
/// `sigillr.appeals` (`sigillr_appeals_total`), FEAT-048.
pub const APPEALS: &str = "sigillr.appeals";
/// `sigillr.reports.open` (`sigillr_reports_open`), FEAT-048.
pub const REPORTS_OPEN: &str = "sigillr.reports.open";
/// `sigillr.domain_proof.checks` (`sigillr_domain_proof_checks_total`), FTR-030.
pub const DOMAIN_PROOF_CHECKS: &str = "sigillr.domain_proof.checks";
/// `sigillr.reports.oldest_open_age` (`sigillr_reports_oldest_open_age_seconds`), FTR-029.
pub const REPORTS_OLDEST_OPEN_AGE: &str = "sigillr.reports.oldest_open_age";
/// `sigillr.did.requests` (`sigillr_did_requests_total`), FEAT-042.
pub const DID_REQUESTS: &str = "sigillr.did.requests";
/// `sigillr.did.key_skipped` (`sigillr_did_key_skipped_total`), FEAT-042.
pub const DID_KEY_SKIPPED: &str = "sigillr.did.key_skipped";
/// `sigillr.nip05.requests` (`sigillr_nip05_requests_total`), FEAT-044.
pub const NIP05_REQUESTS: &str = "sigillr.nip05.requests";
/// `sigillr.lifecycle.parked` (`sigillr_lifecycle_parked_total`), FTR-022.
pub const LIFECYCLE_PARKED: &str = "sigillr.lifecycle.parked";
/// `sigillr.lifecycle.park_backlog` (`sigillr_lifecycle_park_backlog`), FTR-022.
pub const LIFECYCLE_PARK_BACKLOG: &str = "sigillr.lifecycle.park_backlog";
/// `sigillr.provisional.held` (`sigillr_provisional_held`), FTR-022.
pub const PROVISIONAL_HELD: &str = "sigillr.provisional.held";
/// `sigillr.provisional.reserved_names` (`sigillr_provisional_reserved_names`), FTR-022.
pub const PROVISIONAL_RESERVED_NAMES: &str = "sigillr.provisional.reserved_names";
/// `sigillr.registry.commit.duration` (`sigillr_registry_commit_duration_seconds`, histogram),
/// DEF-027: the time a registry commit holds the writer.
pub const REGISTRY_COMMIT_DURATION: &str = "sigillr.registry.commit.duration";

/// The bucket boundaries of [`REGISTRY_COMMIT_DURATION`], in seconds: fine steps between 10 and
/// 100 ms, where local disk, block volumes and packed commits are told apart, and room to 2.5 s
/// for network file storage.
pub const REGISTRY_COMMIT_BOUNDARIES: [f64; 14] = [
    0.0025, 0.005, 0.01, 0.02, 0.03, 0.04, 0.05, 0.075, 0.1, 0.15, 0.25, 0.5, 1.0, 2.5,
];

/// `sigillr.http.server.duration` (`sigillr_http_server_duration_seconds`, histogram), MNT-008:
/// the time the service took to answer a request, by `host`, `route` group and `status` class.
pub const HTTP_SERVER_DURATION: &str = "sigillr.http.server.duration";
/// The bucket boundaries of [`HTTP_SERVER_DURATION`], in seconds.
pub const HTTP_SERVER_DURATION_BOUNDARIES: [f64; 12] = [
    0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];
/// `sigillr.db.pool.connections` (`sigillr_db_pool_connections`), MNT-008: a pool's connections
/// by `database` and `state` (`in_use`, `idle`).
pub const DB_POOL_CONNECTIONS: &str = "sigillr.db.pool.connections";
/// `sigillr.db.pool.waiting` (`sigillr_db_pool_waiting`), MNT-008: callers waiting for a
/// connection, by `database`.
pub const DB_POOL_WAITING: &str = "sigillr.db.pool.waiting";
/// `sigillr.db.pool.max` (`sigillr_db_pool_max`), MNT-008: a pool's maximum size, by `database`.
pub const DB_POOL_MAX: &str = "sigillr.db.pool.max";
/// `sigillr.slow_hash.in_use` (`sigillr_slow_hash_in_use`), MNT-008: slow-hash permits held.
pub const SLOW_HASH_IN_USE: &str = "sigillr.slow_hash.in_use";
/// `sigillr.slow_hash.limit` (`sigillr_slow_hash_limit`), MNT-008: the slow-hash permits there are.
pub const SLOW_HASH_LIMIT: &str = "sigillr.slow_hash.limit";

/// One database pool's state when the gauges are collected (MNT-008). In use is
/// `size - available`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolReading {
    pub database: PoolDatabase,
    pub max: u64,
    pub size: u64,
    pub available: u64,
    pub waiting: u64,
}

/// The slow-hash permits when the gauges are collected (MNT-008).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlowHashReading {
    pub in_use: u64,
    pub limit: u64,
}

/// Where the pool and slow-hash gauges read their values at each collection (MNT-008). Its
/// methods are called from the exporter's collection and must not block.
pub trait GaugeSource: Send + Sync {
    /// One reading per database pool.
    fn pools(&self) -> Vec<PoolReading>;
    /// The slow-hash permits.
    fn slow_hash(&self) -> SlowHashReading;
}

/// The observable gauges [`Metrics::observe`] registered. Keep it for as long as the gauges
/// should be exported.
#[derive(Default)]
pub struct Observers {
    gauges: Vec<ObservableGauge<u64>>,
}

impl std::fmt::Debug for Observers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observers")
            .field("gauges", &self.gauges.len())
            .finish()
    }
}

struct Instruments {
    registrations: Counter<u64>,
    revocations: Counter<u64>,
    lookups: Counter<u64>,
    rebuild_duration: Gauge<f64>,
    rebuild_last_success: Gauge<f64>,
    build_done: Gauge<u64>,
    build_total: Gauge<u64>,
    logout_deliveries: Counter<u64>,
    introspection: Counter<u64>,
    token_revocations: Counter<u64>,
    second_factor_renewals: Counter<u64>,
    revocation_checks: Counter<u64>,
    ca_status_unknown_keys: Gauge<u64>,
    ca_held_keys: Gauge<u64>,
    ca_hold_events: Counter<u64>,
    disable_events: Counter<u64>,
    disable_pending: Gauge<u64>,
    disable_overdue: Gauge<u64>,
    disable_purge_failures: Counter<u64>,
    kms_errors: Counter<u64>,
    recoveries: Counter<u64>,
    key_binds: Counter<u64>,
    key_challenges: Counter<u64>,
    sigstore_resolves: Counter<u64>,
    audit_spool_bytes: Gauge<f64>,
    audit_oldest_age: Gauge<f64>,
    registry_verified: Gauge<u64>,
    rehash_duration: Gauge<f64>,
    rehash_last_success: Gauge<f64>,
    registry_loose: Gauge<u64>,
    registry_packs: Gauge<u64>,
    registry_disk_bytes: Gauge<f64>,
    pack_duration: Gauge<f64>,
    pack_last_success: Gauge<f64>,
    pack_failures: Counter<u64>,
    pack_objects: Counter<u64>,
    mirror_sync_failures: Counter<u64>,
    commit_sync: opentelemetry::metrics::Histogram<f64>,
    ratelimit_refused: Counter<u64>,
    reports: Counter<u64>,
    appeals: Counter<u64>,
    reports_open: Gauge<u64>,
    reports_oldest_open_age: Gauge<u64>,
    did_requests: Counter<u64>,
    domain_proof_checks: Counter<u64>,
    did_key_skipped: Counter<u64>,
    nip05_requests: Counter<u64>,
    lifecycle_parked: Counter<u64>,
    lifecycle_park_backlog: Gauge<u64>,
    provisional_held: Gauge<u64>,
    provisional_reserved_names: Gauge<u64>,
    registry_commit: Histogram<f64>,
    http_duration: Histogram<f64>,
    meter: Meter,
}

/// The recorders. Cloning is cheap (one `Arc`); a [`Metrics::noop`] records nothing.
#[derive(Clone)]
pub struct Metrics {
    inner: Option<Arc<Instruments>>,
}

impl std::fmt::Debug for Metrics {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Metrics")
            .field("enabled", &self.inner.is_some())
            .finish()
    }
}

fn registration_attrs(outcome: RegistrationOutcome) -> [KeyValue; 1] {
    [KeyValue::new(OUTCOME, outcome.as_str())]
}

fn pack_stored_attr(stored: PackStored) -> KeyValue {
    KeyValue::new(STORED, stored.as_str())
}

fn revocation_attrs(by: RevokedBy) -> [KeyValue; 1] {
    [KeyValue::new(BY, by.as_str())]
}

fn lookup_attrs(key: LookupKey, result: LookupResult) -> [KeyValue; 2] {
    [
        KeyValue::new(KEY, key.as_str()),
        KeyValue::new(RESULT, result.as_str()),
    ]
}

fn logout_attrs(result: LogoutResult) -> [KeyValue; 1] {
    [KeyValue::new(RESULT, result.as_str())]
}

fn introspection_attrs(active: bool) -> [KeyValue; 1] {
    [KeyValue::new(ACTIVE, active_as_str(active))]
}

fn token_attrs(kind: TokenKind) -> [KeyValue; 1] {
    [KeyValue::new(KIND, kind.as_str())]
}

fn check_attrs(source: CheckSource, result: CheckResult) -> [KeyValue; 2] {
    [
        KeyValue::new(SOURCE, source.as_str()),
        KeyValue::new(RESULT, result.as_str()),
    ]
}

fn hold_attrs(event: HoldEvent) -> [KeyValue; 1] {
    [KeyValue::new(EVENT, event.as_str())]
}

fn disable_attrs(event: DisableEvent) -> [KeyValue; 1] {
    [KeyValue::new(EVENT, event.as_str())]
}

fn kms_attrs(op: KmsOperation) -> [KeyValue; 1] {
    [KeyValue::new(OPERATION, op.as_str())]
}

fn recovery_attrs(result: RecoveryResult) -> [KeyValue; 1] {
    [KeyValue::new(RESULT, result.as_str())]
}

fn sigstore_resolve_attrs(outcome: ResolveOutcome) -> [KeyValue; 1] {
    [KeyValue::new(OUTCOME, outcome.as_str())]
}

fn key_bind_attrs(kind: SigningKeyKind, outcome: KeyBindOutcome) -> [KeyValue; 2] {
    [
        KeyValue::new(KIND, kind.as_str()),
        KeyValue::new(OUTCOME, outcome.as_str()),
    ]
}

fn key_challenge_attrs(kind: SigningKeyKind) -> [KeyValue; 1] {
    [KeyValue::new(KIND, kind.as_str())]
}

fn rate_class_attrs(class: RateClass) -> [KeyValue; 1] {
    [KeyValue::new(CLASS, class.as_str())]
}

fn domain_proof_attrs(outcome: DomainProofOutcome) -> [KeyValue; 1] {
    [KeyValue::new(OUTCOME, outcome.as_str())]
}

fn did_outcome_attrs(outcome: DidOutcome) -> [KeyValue; 1] {
    [KeyValue::new(OUTCOME, outcome.as_str())]
}

fn did_key_kind_attrs(kind: DidKeyKind) -> [KeyValue; 1] {
    [KeyValue::new(KIND, kind.as_str())]
}

fn nip05_result_attrs(result: Nip05Result) -> [KeyValue; 1] {
    [KeyValue::new(RESULT, result.as_str())]
}

impl Metrics {
    /// Builds the instruments on `meter` and primes every series: each label combination of each
    /// counter is added 0 and both gauges are set to 0, so every series exists from the first
    /// export.
    pub fn new(meter: &Meter) -> Metrics {
        let i = Instruments {
            registrations: meter
                .u64_counter(REGISTRATIONS)
                .with_unit("{registration}")
                .with_description("Registration attempts that reached the decision point")
                .build(),
            revocations: meter
                .u64_counter(REVOCATIONS)
                .with_unit("{revocation}")
                .with_description("Keys revoked (revocation commits made)")
                .build(),
            lookups: meter
                .u64_counter(LOOKUPS)
                .with_unit("{lookup}")
                .with_description("Public lookups answered")
                .build(),
            rebuild_duration: meter
                .f64_gauge(INDEX_REBUILD_DURATION)
                .with_unit("s")
                .with_description("Wall time of the last finished index rebuild")
                .build(),
            rebuild_last_success: meter
                .f64_gauge(INDEX_REBUILD_LAST_SUCCESS)
                .with_unit("s")
                .with_description("Unix time the last index rebuild finished")
                .build(),
            build_done: meter
                .u64_gauge(INDEX_BUILD_DONE)
                .with_unit("{identity}")
                .with_description("Identities the running full index build has written")
                .build(),
            build_total: meter
                .u64_gauge(INDEX_BUILD_TOTAL)
                .with_unit("{identity}")
                .with_description("Identities the running full index build will write")
                .build(),
            logout_deliveries: meter
                .u64_counter(LOGOUT_DELIVERIES)
                .with_unit("{delivery}")
                .with_description("Back-channel logout deliveries to clients, by result")
                .build(),
            introspection: meter
                .u64_counter(INTROSPECTION)
                .with_unit("{request}")
                .with_description("Token introspection requests answered, by active")
                .build(),
            token_revocations: meter
                .u64_counter(TOKEN_REVOCATIONS)
                .with_unit("{revocation}")
                .with_description("OAuth tokens revoked, by kind")
                .build(),
            second_factor_renewals: meter
                .u64_counter(SECOND_FACTOR_RENEWALS)
                .with_unit("{renewal}")
                .with_description("Second factors renewed")
                .build(),
            revocation_checks: meter
                .u64_counter(REVOCATION_CHECKS)
                .with_unit("{check}")
                .with_description("CA revocation checks finished, by source and result")
                .build(),
            ca_status_unknown_keys: meter
                .u64_gauge(CA_STATUS_UNKNOWN_KEYS)
                .with_unit("{key}")
                .with_description("CA-issued keys with no fresh revocation answer")
                .build(),
            ca_held_keys: meter
                .u64_gauge(CA_HELD_KEYS)
                .with_unit("{key}")
                .with_description("Bound keys whose certificate their CA has put on hold")
                .build(),
            ca_hold_events: meter
                .u64_counter(CA_HOLD_EVENTS)
                .with_unit("{event}")
                .with_description("CA holds on bound keys started, lifted or made final")
                .build(),
            disable_events: meter
                .u64_counter(DISABLE_EVENTS)
                .with_unit("{event}")
                .with_description("Steps of identities' disables: requested, cancelled, completed")
                .build(),
            disable_pending: meter
                .u64_gauge(DISABLE_PENDING)
                .with_unit("{identity}")
                .with_description("Identities in their disable window")
                .build(),
            disable_overdue: meter
                .u64_gauge(DISABLE_OVERDUE)
                .with_unit("s")
                .with_description("How long the oldest disable past its deadline has waited")
                .build(),
            disable_purge_failures: meter
                .u64_counter(DISABLE_PURGE_FAILURES)
                .with_unit("{failure}")
                .with_description("Purges of a disabled identity's private data that failed")
                .build(),
            kms_errors: meter
                .u64_counter(KMS_ERRORS)
                .with_unit("{error}")
                .with_description("Key-management seal and open failures, by operation")
                .build(),
            recoveries: meter
                .u64_counter(RECOVERIES)
                .with_unit("{recovery}")
                .with_description("Account recoveries, by stage")
                .build(),
            key_binds: meter
                .u64_counter(KEY_BINDS)
                .with_unit("{bind}")
                .with_description("Signing-key binds by challenge, by key kind and outcome")
                .build(),
            key_challenges: meter
                .u64_counter(KEY_CHALLENGES)
                .with_unit("{challenge}")
                .with_description("Signing-key challenges issued, by key kind")
                .build(),
            sigstore_resolves: meter
                .u64_counter(SIGSTORE_RESOLVE)
                .with_unit("{resolution}")
                .with_description(
                    "Sigstore signing certificates resolved to identities, by outcome",
                )
                .build(),
            audit_spool_bytes: meter
                .f64_gauge(AUDIT_SPOOL_BYTES)
                .with_unit("By")
                .with_description("Audit event bytes in the local spool, not yet uploaded")
                .build(),
            audit_oldest_age: meter
                .f64_gauge(AUDIT_OLDEST_UNUPLOADED_AGE)
                .with_unit("s")
                .with_description("Age of the oldest audit event not yet uploaded; 0 when none")
                .build(),
            registry_verified: meter
                .u64_gauge(REGISTRY_VERIFIED)
                .with_description(
                    "1 while every registry object read matched its id; 0 once one did not",
                )
                .build(),
            rehash_duration: meter
                .f64_gauge(REGISTRY_REHASH_DURATION)
                .with_unit("s")
                .with_description("Wall time of the last full registry rehash that passed")
                .build(),
            rehash_last_success: meter
                .f64_gauge(REGISTRY_REHASH_LAST_SUCCESS)
                .with_unit("s")
                .with_description("Unix time the last full registry rehash passed")
                .build(),
            registry_loose: meter
                .u64_gauge(REGISTRY_LOOSE_OBJECTS)
                .with_unit("{object}")
                .with_description("Loose objects in the registry at the end of the last pass")
                .build(),
            registry_packs: meter
                .u64_gauge(REGISTRY_PACKS)
                .with_unit("{pack}")
                .with_description("Packs in the registry at the end of the last pass")
                .build(),
            registry_disk_bytes: meter
                .f64_gauge(REGISTRY_DISK_BYTES)
                .with_unit("By")
                .with_description("Bytes the registry's objects take on disk")
                .build(),
            pack_duration: meter
                .f64_gauge(REGISTRY_PACK_DURATION)
                .with_unit("s")
                .with_description("Wall time of the last registry packing pass that succeeded")
                .build(),
            pack_last_success: meter
                .f64_gauge(REGISTRY_PACK_LAST_SUCCESS)
                .with_unit("s")
                .with_description("Unix time the last registry packing pass succeeded")
                .build(),
            pack_failures: meter
                .u64_counter(REGISTRY_PACK_FAILURES)
                .with_unit("{pass}")
                .with_description("Registry packing passes that failed")
                .build(),
            pack_objects: meter
                .u64_counter(REGISTRY_PACK_OBJECTS)
                .with_unit("{object}")
                .with_description("Objects registry packing passes wrote, as deltas or in full")
                .build(),
            mirror_sync_failures: meter
                .u64_counter(MIRROR_SYNC_FAILURES)
                .with_unit("{attempt}")
                .with_description("Mirror sync attempts that failed")
                .build(),
            commit_sync: meter
                .f64_histogram(REGISTRY_COMMIT_SYNC_DURATION)
                .with_unit("s")
                .with_description("Time a registry commit spent inside its syncs")
                .with_boundaries(REGISTRY_COMMIT_SYNC_BOUNDARIES.to_vec())
                .build(),
            ratelimit_refused: meter
                .u64_counter(RATELIMIT_REFUSED)
                .with_unit("{request}")
                .with_description("Requests refused by a rate limit, by class")
                .build(),
            reports: meter
                .u64_counter(REPORTS)
                .with_unit("{report}")
                .with_description("Impersonation reports filed")
                .build(),
            appeals: meter
                .u64_counter(APPEALS)
                .with_unit("{appeal}")
                .with_description("Name-refusal appeals filed")
                .build(),
            reports_open: meter
                .u64_gauge(REPORTS_OPEN)
                .with_unit("{report}")
                .with_description("Impersonation reports not yet decided")
                .build(),
            domain_proof_checks: meter
                .u64_counter(DOMAIN_PROOF_CHECKS)
                .with_unit("{check}")
                .with_description("Domain-proof checks and proof changes, by outcome")
                .build(),
            reports_oldest_open_age: meter
                .u64_gauge(REPORTS_OLDEST_OPEN_AGE)
                .with_unit("s")
                .with_description(
                    "How long the oldest impersonation report not yet decided has been open",
                )
                .build(),
            did_requests: meter
                .u64_counter(DID_REQUESTS)
                .with_unit("{request}")
                .with_description("did:web document requests, by outcome")
                .build(),
            did_key_skipped: meter
                .u64_counter(DID_KEY_SKIPPED)
                .with_unit("{key}")
                .with_description(
                    "Keys left out of a did:web document because they did not parse, by kind",
                )
                .build(),
            nip05_requests: meter
                .u64_counter(NIP05_REQUESTS)
                .with_unit("{request}")
                .with_description("NIP-05 name requests, by result")
                .build(),
            lifecycle_parked: meter
                .u64_counter(LIFECYCLE_PARKED)
                .with_unit("{identity}")
                .with_description("Identities parked for having no valid key for the park period")
                .build(),
            lifecycle_park_backlog: meter
                .u64_gauge(LIFECYCLE_PARK_BACKLOG)
                .with_unit("{identity}")
                .with_description("Identities due to be parked that a park run left for the next")
                .build(),
            provisional_held: meter
                .u64_gauge(PROVISIONAL_HELD)
                .with_unit("{registration}")
                .with_description("Provisional registrations held, not published yet")
                .build(),
            provisional_reserved_names: meter
                .u64_gauge(PROVISIONAL_RESERVED_NAMES)
                .with_unit("{name}")
                .with_description("Names reserved after a used provisional registration expired")
                .build(),
            registry_commit: meter
                .f64_histogram(REGISTRY_COMMIT_DURATION)
                .with_unit("s")
                .with_description("Time a registry commit holds the writer")
                .with_boundaries(REGISTRY_COMMIT_BOUNDARIES.to_vec())
                .build(),
            http_duration: meter
                .f64_histogram(HTTP_SERVER_DURATION)
                .with_unit("s")
                .with_description("Time the service took to answer a request")
                .with_boundaries(HTTP_SERVER_DURATION_BOUNDARIES.to_vec())
                .build(),
            meter: meter.clone(),
        };
        for o in RegistrationOutcome::ALL {
            i.registrations.add(0, &registration_attrs(o));
        }
        for b in RevokedBy::ALL {
            i.revocations.add(0, &revocation_attrs(b));
        }
        for k in LookupKey::ALL {
            for r in LookupResult::ALL {
                i.lookups.add(0, &lookup_attrs(k, r));
            }
        }
        for r in LogoutResult::ALL {
            i.logout_deliveries.add(0, &logout_attrs(r));
        }
        for a in [true, false] {
            i.introspection.add(0, &introspection_attrs(a));
        }
        for k in TokenKind::ALL {
            i.token_revocations.add(0, &token_attrs(k));
        }
        i.second_factor_renewals.add(0, &[]);
        for src in CheckSource::ALL {
            for r in CheckResult::ALL {
                i.revocation_checks.add(0, &check_attrs(src, r));
            }
        }
        i.ca_status_unknown_keys.record(0, &[]);
        i.ca_held_keys.record(0, &[]);
        for e in HoldEvent::ALL {
            i.ca_hold_events.add(0, &hold_attrs(e));
        }
        for e in DisableEvent::ALL {
            i.disable_events.add(0, &disable_attrs(e));
        }
        i.disable_pending.record(0, &[]);
        i.disable_overdue.record(0, &[]);
        i.disable_purge_failures.add(0, &[]);
        for o in KmsOperation::ALL {
            i.kms_errors.add(0, &kms_attrs(o));
        }
        for r in RecoveryResult::ALL {
            i.recoveries.add(0, &recovery_attrs(r));
        }
        for k in SigningKeyKind::ALL {
            for o in KeyBindOutcome::ALL {
                i.key_binds.add(0, &key_bind_attrs(k, o));
            }
            i.key_challenges.add(0, &key_challenge_attrs(k));
        }
        for o in ResolveOutcome::ALL {
            i.sigstore_resolves.add(0, &sigstore_resolve_attrs(o));
        }
        i.rebuild_duration.record(0.0, &[]);
        i.rebuild_last_success.record(0.0, &[]);
        i.build_done.record(0, &[]);
        i.build_total.record(0, &[]);
        i.audit_spool_bytes.record(0.0, &[]);
        i.audit_oldest_age.record(0.0, &[]);
        i.registry_verified.record(1, &[]);
        i.rehash_duration.record(0.0, &[]);
        i.rehash_last_success.record(0.0, &[]);
        i.registry_loose.record(0, &[]);
        i.registry_packs.record(0, &[]);
        i.registry_disk_bytes.record(0.0, &[]);
        i.pack_duration.record(0.0, &[]);
        i.pack_last_success.record(0.0, &[]);
        i.pack_failures.add(0, &[]);
        for c in RateClass::ALL {
            i.ratelimit_refused.add(0, &rate_class_attrs(c));
        }
        i.reports.add(0, &[]);
        i.appeals.add(0, &[]);
        i.reports_open.record(0, &[]);
        i.reports_oldest_open_age.record(0, &[]);
        for o in DidOutcome::ALL {
            i.did_requests.add(0, &did_outcome_attrs(o));
        }
        for o in DomainProofOutcome::ALL {
            i.domain_proof_checks.add(0, &domain_proof_attrs(o));
        }
        for k in DidKeyKind::ALL {
            i.did_key_skipped.add(0, &did_key_kind_attrs(k));
        }
        for r in Nip05Result::ALL {
            i.nip05_requests.add(0, &nip05_result_attrs(r));
        }
        i.lifecycle_parked.add(0, &[]);
        i.lifecycle_park_backlog.record(0, &[]);
        i.provisional_held.record(0, &[]);
        i.provisional_reserved_names.record(0, &[]);
        Metrics {
            inner: Some(Arc::new(i)),
        }
    }

    /// Metrics that record nothing: for tests and for metrics turned off.
    pub fn noop() -> Metrics {
        Metrics { inner: None }
    }

    /// A registration attempt reached the decision point.
    pub fn registration(&self, outcome: RegistrationOutcome) {
        if let Some(i) = &self.inner {
            i.registrations.add(1, &registration_attrs(outcome));
        }
    }

    /// A key was revoked (a revocation commit was made).
    pub fn revocation(&self, by: RevokedBy) {
        if let Some(i) = &self.inner {
            i.revocations.add(1, &revocation_attrs(by));
        }
    }

    /// A public lookup was answered.
    pub fn lookup(&self, key: LookupKey, result: LookupResult) {
        if let Some(i) = &self.inner {
            i.lookups.add(1, &lookup_attrs(key, result));
        }
    }

    /// An index rebuild finished: `took` is its wall time, `finished_at` when it finished. Both
    /// gauges are replaced.
    pub fn index_rebuild_finished(&self, took: Duration, finished_at: SystemTime) {
        if let Some(i) = &self.inner {
            let at = finished_at
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            i.rebuild_duration.record(took.as_secs_f64(), &[]);
            i.rebuild_last_success.record(at, &[]);
        }
    }

    /// A full index build is running: `done` identities written of `total`. Both gauges are
    /// replaced; the last values stay after the build ends.
    pub fn index_build_progress(&self, done: u64, total: u64) {
        if let Some(i) = &self.inner {
            i.build_done.record(done, &[]);
            i.build_total.record(total, &[]);
        }
    }

    /// Replaces the registry-verified gauge (1 or 0), DEF-007.
    pub fn registry_verified(&self, verified: bool) {
        if let Some(i) = &self.inner {
            i.registry_verified.record(u64::from(verified), &[]);
        }
    }

    /// A full registry rehash passed: `took` is its wall time, `finished_at` when it finished.
    /// Both gauges are replaced, as [`Metrics::index_rebuild_finished`] does.
    pub fn registry_rehash_finished(&self, took: Duration, finished_at: SystemTime) {
        if let Some(i) = &self.inner {
            let at = finished_at
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            i.rehash_duration.record(took.as_secs_f64(), &[]);
            i.rehash_last_success.record(at, &[]);
        }
    }

    /// A registry packing pass succeeded (DEF-026): replaces the duration and last-success
    /// gauges and the loose-object, pack and disk gauges.
    pub fn registry_pack_finished(
        &self,
        took: Duration,
        finished_at: SystemTime,
        loose: u64,
        packs: u64,
        disk_bytes: u64,
    ) {
        if let Some(i) = &self.inner {
            let at = finished_at
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            i.pack_duration.record(took.as_secs_f64(), &[]);
            i.pack_last_success.record(at, &[]);
            i.registry_loose.record(loose, &[]);
            i.registry_packs.record(packs, &[]);
            i.registry_disk_bytes.record(disk_bytes as f64, &[]);
        }
    }

    /// A registry packing pass wrote `deltas` objects as offset deltas and `full` objects in full
    /// (FTR-025; not primed: the series appear at the first pass that writes a pack).
    pub fn registry_pack_objects(&self, deltas: u64, full: u64) {
        if let Some(i) = &self.inner {
            i.pack_objects
                .add(deltas, &[pack_stored_attr(PackStored::Delta)]);
            i.pack_objects
                .add(full, &[pack_stored_attr(PackStored::Full)]);
        }
    }

    /// A registry packing pass failed (DEF-026).
    pub fn registry_pack_failed(&self) {
        if let Some(i) = &self.inner {
            i.pack_failures.add(1, &[]);
        }
    }

    /// A mirror's in-process sync attempt failed (FTR-002); the mirror keeps serving.
    pub fn mirror_sync_failure(&self) {
        if let Some(i) = &self.inner {
            i.mirror_sync_failures.add(1, &[]);
        }
    }

    /// A registry commit that moved the head spent `syncing` inside its syncs (DEF-026; not
    /// primed: the series appear at the first commit).
    pub fn registry_commit_sync(&self, syncing: Duration) {
        if let Some(i) = &self.inner {
            i.commit_sync.record(syncing.as_secs_f64(), &[]);
        }
    }

    /// One back-channel logout delivery ended (FEAT-028).
    pub fn logout_delivery(&self, result: LogoutResult) {
        if let Some(i) = &self.inner {
            i.logout_deliveries.add(1, &logout_attrs(result));
        }
    }

    /// A token introspection was answered, `active` or not (FEAT-029).
    pub fn introspection(&self, active: bool) {
        if let Some(i) = &self.inner {
            i.introspection.add(1, &introspection_attrs(active));
        }
    }

    /// An OAuth token was revoked (FEAT-029).
    pub fn token_revocation(&self, kind: TokenKind) {
        if let Some(i) = &self.inner {
            i.token_revocations.add(1, &token_attrs(kind));
        }
    }

    /// The audit spool's backlog (FTR-001): its bytes and the age of its oldest event not yet
    /// uploaded (`None`: nothing waits). Both gauges are replaced.
    pub fn audit_backlog(&self, spool_bytes: u64, oldest_age: Option<Duration>) {
        if let Some(i) = &self.inner {
            #[allow(clippy::cast_precision_loss)]
            i.audit_spool_bytes.record(spool_bytes as f64, &[]);
            i.audit_oldest_age
                .record(oldest_age.map_or(0.0, |d| d.as_secs_f64()), &[]);
        }
    }

    /// A second factor was renewed (FEAT-034).
    pub fn second_factor_renewal(&self) {
        if let Some(i) = &self.inner {
            i.second_factor_renewals.add(1, &[]);
        }
    }

    /// A CA revocation check finished (FEAT-017).
    pub fn revocation_check(&self, source: CheckSource, result: CheckResult) {
        if let Some(i) = &self.inner {
            i.revocation_checks.add(1, &check_attrs(source, result));
        }
    }

    /// The number of CA-issued keys with no fresh revocation answer; set (not added) at the end
    /// of each CA sweep (FEAT-017).
    pub fn ca_status_unknown_keys(&self, n: u64) {
        if let Some(i) = &self.inner {
            i.ca_status_unknown_keys.record(n, &[]);
        }
    }

    /// The number of bound keys on hold by their CA; set (not added) at the end of each CA
    /// sweep (FTR-013).
    pub fn ca_held_keys(&self, n: u64) {
        if let Some(i) = &self.inner {
            i.ca_held_keys.record(n, &[]);
        }
    }

    /// A CA's hold on a bound key started, was lifted, or became final (FTR-013).
    pub fn hold_event(&self, event: HoldEvent) {
        if let Some(i) = &self.inner {
            i.ca_hold_events.add(1, &hold_attrs(event));
        }
    }

    /// A step of an identity's disable (FEAT-036).
    pub fn disable_event(&self, event: DisableEvent) {
        if let Some(i) = &self.inner {
            i.disable_events.add(1, &disable_attrs(event));
        }
    }

    /// Identities in their disable window, and how many seconds the oldest disable past its
    /// deadline has waited (0 when none); set (not added) at each finaliser run (FEAT-036).
    pub fn disable_backlog(&self, pending: u64, overdue_seconds: u64) {
        if let Some(i) = &self.inner {
            i.disable_pending.record(pending, &[]);
            i.disable_overdue.record(overdue_seconds, &[]);
        }
    }

    /// A purge of a disabled identity's private data failed; it is retried (FEAT-036).
    pub fn disable_purge_failure(&self) {
        if let Some(i) = &self.inner {
            i.disable_purge_failures.add(1, &[]);
        }
    }

    /// A registry commit ended after holding the writer for `took` (not primed: the series
    /// appear at the first commit).
    pub fn registry_commit(&self, took: Duration, result: CommitResult) {
        if let Some(i) = &self.inner {
            i.registry_commit.record(
                took.as_secs_f64(),
                &[KeyValue::new(RESULT, result.as_str())],
            );
        }
    }

    /// A key-management seal or open failed.
    pub fn kms_error(&self, operation: KmsOperation) {
        if let Some(i) = &self.inner {
            i.kms_errors.add(1, &kms_attrs(operation));
        }
    }

    /// An account recovery reached a stage.
    pub fn recovery(&self, result: RecoveryResult) {
        if let Some(i) = &self.inner {
            i.recoveries.add(1, &recovery_attrs(result));
        }
    }

    /// A signing-key bind by challenge ended (FEAT-041).
    pub fn key_bind(&self, kind: SigningKeyKind, outcome: KeyBindOutcome) {
        if let Some(i) = &self.inner {
            i.key_binds.add(1, &key_bind_attrs(kind, outcome));
        }
    }

    /// A Sigstore certificate resolution ended (FEAT-043).
    pub fn sigstore_resolve(&self, outcome: ResolveOutcome) {
        if let Some(i) = &self.inner {
            i.sigstore_resolves.add(1, &sigstore_resolve_attrs(outcome));
        }
    }

    /// A signing-key challenge was issued (FEAT-041).
    pub fn key_challenge(&self, kind: SigningKeyKind) {
        if let Some(i) = &self.inner {
            i.key_challenges.add(1, &key_challenge_attrs(kind));
        }
    }

    /// A request was refused by a rate limit of `class` (FEAT-048).
    pub fn ratelimit_refused(&self, class: RateClass) {
        if let Some(i) = &self.inner {
            i.ratelimit_refused.add(1, &rate_class_attrs(class));
        }
    }

    /// An impersonation report was filed (FEAT-048).
    pub fn report_filed(&self) {
        if let Some(i) = &self.inner {
            i.reports.add(1, &[]);
        }
    }

    /// A name-refusal appeal was filed (FEAT-048).
    pub fn appeal_filed(&self) {
        if let Some(i) = &self.inner {
            i.appeals.add(1, &[]);
        }
    }

    /// The number of impersonation reports not yet decided (FEAT-048).
    pub fn reports_open(&self, n: u64) {
        if let Some(i) = &self.inner {
            i.reports_open.record(n, &[]);
        }
    }

    /// A domain-proof check or proof change ended with `outcome` (FTR-030).
    pub fn domain_proof_check(&self, outcome: DomainProofOutcome) {
        if let Some(i) = &self.inner {
            i.domain_proof_checks.add(1, &domain_proof_attrs(outcome));
        }
    }

    /// How many seconds the oldest impersonation report not yet decided has been open; 0 when
    /// none is. Set, not added (FTR-029).
    pub fn reports_oldest_open_age(&self, seconds: u64) {
        if let Some(i) = &self.inner {
            i.reports_oldest_open_age.record(seconds, &[]);
        }
    }

    /// A did:web document request ended with `outcome` (FEAT-042).
    pub fn did_request(&self, outcome: DidOutcome) {
        if let Some(i) = &self.inner {
            i.did_requests.add(1, &did_outcome_attrs(outcome));
        }
    }

    /// An identity was parked (FTR-022).
    pub fn identity_parked(&self) {
        if let Some(i) = &self.inner {
            i.lifecycle_parked.add(1, &[]);
        }
    }

    /// The identities due to be parked that a park run left for the next; set at each run
    /// (FTR-022).
    pub fn park_backlog(&self, left: u64) {
        if let Some(i) = &self.inner {
            i.lifecycle_park_backlog.record(left, &[]);
        }
    }

    /// The provisional registrations held and the names reserved; set at each purge run
    /// (FTR-022).
    pub fn provisional_counts(&self, held: u64, reserved_names: u64) {
        if let Some(i) = &self.inner {
            i.provisional_held.record(held, &[]);
            i.provisional_reserved_names.record(reserved_names, &[]);
        }
    }

    /// A key of `kind` was left out of a did:web document because it did not parse (FEAT-042).
    pub fn did_key_skipped(&self, kind: DidKeyKind) {
        if let Some(i) = &self.inner {
            i.did_key_skipped.add(1, &did_key_kind_attrs(kind));
        }
    }

    /// A NIP-05 name request ended with `result` (FEAT-044).
    pub fn nip05_request(&self, result: Nip05Result) {
        if let Some(i) = &self.inner {
            i.nip05_requests.add(1, &nip05_result_attrs(result));
        }
    }

    /// A request was answered (MNT-008): `took` from its arrival to its response (not primed:
    /// the series appear at the first request).
    pub fn http_request(
        &self,
        host: HostKind,
        route: RouteGroup,
        status: StatusClass,
        took: Duration,
    ) {
        if let Some(i) = &self.inner {
            i.http_duration.record(
                took.as_secs_f64(),
                &[
                    KeyValue::new(HOST, host.as_str()),
                    KeyValue::new(ROUTE, route.as_str()),
                    KeyValue::new(STATUS, status.as_str()),
                ],
            );
        }
    }

    /// Registers the pool and slow-hash gauges (MNT-008), read from `source` at each
    /// collection. The returned [`Observers`] holds them; on [`Metrics::noop`] it is empty.
    pub fn observe(&self, source: Arc<dyn GaugeSource>) -> Observers {
        let Some(i) = &self.inner else {
            return Observers::default();
        };
        let s = source.clone();
        let connections = i
            .meter
            .u64_observable_gauge(DB_POOL_CONNECTIONS)
            .with_unit("{connection}")
            .with_description("Database pool connections, in use and idle")
            .with_callback(move |o| {
                for p in s.pools() {
                    let db = KeyValue::new(DATABASE, p.database.as_str());
                    o.observe(
                        p.size.saturating_sub(p.available),
                        &[db.clone(), KeyValue::new(STATE, "in_use")],
                    );
                    o.observe(p.available, &[db, KeyValue::new(STATE, "idle")]);
                }
            })
            .build();
        let s = source.clone();
        let waiting = i
            .meter
            .u64_observable_gauge(DB_POOL_WAITING)
            .with_unit("{caller}")
            .with_description("Callers waiting for a database pool connection")
            .with_callback(move |o| {
                for p in s.pools() {
                    o.observe(p.waiting, &[KeyValue::new(DATABASE, p.database.as_str())]);
                }
            })
            .build();
        let s = source.clone();
        let max = i
            .meter
            .u64_observable_gauge(DB_POOL_MAX)
            .with_unit("{connection}")
            .with_description("A database pool's maximum size")
            .with_callback(move |o| {
                for p in s.pools() {
                    o.observe(p.max, &[KeyValue::new(DATABASE, p.database.as_str())]);
                }
            })
            .build();
        let s = source.clone();
        let in_use = i
            .meter
            .u64_observable_gauge(SLOW_HASH_IN_USE)
            .with_unit("{permit}")
            .with_description("Slow-hash permits held")
            .with_callback(move |o| o.observe(s.slow_hash().in_use, &[]))
            .build();
        let s = source;
        let limit = i
            .meter
            .u64_observable_gauge(SLOW_HASH_LIMIT)
            .with_unit("{permit}")
            .with_description("Slow-hash permits there are")
            .with_callback(move |o| o.observe(s.slow_hash().limit, &[]))
            .build();
        Observers {
            gauges: vec![connections, waiting, max, in_use, limit],
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData, ResourceMetrics};
    use opentelemetry_sdk::metrics::{InMemoryMetricExporter, PeriodicReader, SdkMeterProvider};

    use super::*;

    fn provider() -> (SdkMeterProvider, InMemoryMetricExporter) {
        let exporter = InMemoryMetricExporter::default();
        let reader = PeriodicReader::builder(exporter.clone())
            .with_interval(Duration::from_secs(3600))
            .build();
        let provider = SdkMeterProvider::builder()
            .with_resource(crate::resource("0.0.0-test"))
            .with_reader(reader)
            .build();
        (provider, exporter)
    }

    fn last(provider: &SdkMeterProvider, exporter: &InMemoryMetricExporter) -> ResourceMetrics {
        provider.force_flush().expect("flush");
        exporter
            .get_finished_metrics()
            .expect("metrics")
            .pop()
            .expect("one export")
    }

    fn gauge(rm: &ResourceMetrics, name: &str) -> f64 {
        let m = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == name)
            .expect("gauge exported");
        match m.data() {
            AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                g.data_points().next().expect("one point").value()
            }
            _ => panic!("{name} is not an f64 gauge"),
        }
    }

    #[test]
    fn metrics_have_no_identifying_labels() {
        // Values a careless caller might hold; the API cannot take them, and the exported data
        // must not contain them.
        let user_id = "sentinel-user-7f3a";
        let fingerprint = "SHA256:sentinelFingerprint9c2e";
        let subject = "CN=Sentinel Subject,O=Sentinel Org";

        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        for o in RegistrationOutcome::ALL {
            m.registration(o);
        }
        for b in RevokedBy::ALL {
            m.revocation(b);
        }
        for k in LookupKey::ALL {
            for r in LookupResult::ALL {
                m.lookup(k, r);
            }
        }
        m.index_rebuild_finished(Duration::from_millis(1500), SystemTime::now());
        for r in LogoutResult::ALL {
            m.logout_delivery(r);
        }
        m.introspection(true);
        m.introspection(false);
        for k in TokenKind::ALL {
            m.token_revocation(k);
        }
        m.second_factor_renewal();
        for src in CheckSource::ALL {
            for r in CheckResult::ALL {
                m.revocation_check(src, r);
            }
        }
        m.ca_status_unknown_keys(3);
        m.ca_held_keys(2);
        for e in HoldEvent::ALL {
            m.hold_event(e);
        }
        for e in DisableEvent::ALL {
            m.disable_event(e);
        }
        m.disable_backlog(2, 30);
        m.disable_purge_failure();
        for o in KmsOperation::ALL {
            m.kms_error(o);
        }
        for r in RecoveryResult::ALL {
            m.recovery(r);
        }
        for k in SigningKeyKind::ALL {
            for o in KeyBindOutcome::ALL {
                m.key_bind(k, o);
            }
            m.key_challenge(k);
        }
        for o in ResolveOutcome::ALL {
            m.sigstore_resolve(o);
        }
        for c in RateClass::ALL {
            m.ratelimit_refused(c);
        }
        m.report_filed();
        m.appeal_filed();
        m.reports_open(4);
        m.reports_oldest_open_age(86_400);
        for o in DidOutcome::ALL {
            m.did_request(o);
        }
        for o in DomainProofOutcome::ALL {
            m.domain_proof_check(o);
        }
        for k in DidKeyKind::ALL {
            m.did_key_skipped(k);
        }
        for r in Nip05Result::ALL {
            m.nip05_request(r);
        }
        m.identity_parked();
        m.park_backlog(3);
        m.provisional_counts(2, 1);
        let rm = last(&provider, &exporter);

        let allowed_values: BTreeSet<&str> = RegistrationOutcome::ALL
            .iter()
            .map(|v| v.as_str())
            .chain(RevokedBy::ALL.iter().map(|v| v.as_str()))
            .chain(LookupKey::ALL.iter().map(|v| v.as_str()))
            .chain(LookupResult::ALL.iter().map(|v| v.as_str()))
            .chain(LogoutResult::ALL.iter().map(|v| v.as_str()))
            .chain(TokenKind::ALL.iter().map(|v| v.as_str()))
            .chain(CheckSource::ALL.iter().map(|v| v.as_str()))
            .chain(CheckResult::ALL.iter().map(|v| v.as_str()))
            .chain(HoldEvent::ALL.iter().map(|v| v.as_str()))
            .chain(DisableEvent::ALL.iter().map(|v| v.as_str()))
            .chain(KmsOperation::ALL.iter().map(|v| v.as_str()))
            .chain(RecoveryResult::ALL.iter().map(|v| v.as_str()))
            .chain(SigningKeyKind::ALL.iter().map(|v| v.as_str()))
            .chain(KeyBindOutcome::ALL.iter().map(|v| v.as_str()))
            .chain(ResolveOutcome::ALL.iter().map(|v| v.as_str()))
            .chain(RateClass::ALL.iter().map(|v| v.as_str()))
            .chain(DidOutcome::ALL.iter().map(|v| v.as_str()))
            .chain(DomainProofOutcome::ALL.iter().map(|v| v.as_str()))
            .chain(DidKeyKind::ALL.iter().map(|v| v.as_str()))
            .chain(Nip05Result::ALL.iter().map(|v| v.as_str()))
            .chain([active_as_str(true), active_as_str(false)])
            .collect();
        let mut keys = BTreeSet::new();
        let mut check = |attrs: &mut dyn Iterator<Item = &KeyValue>| {
            for kv in attrs {
                keys.insert(kv.key.as_str().to_owned());
                let v = kv.value.as_str();
                assert!(allowed_values.contains(v.as_ref()), "unknown value {v}");
            }
        };
        for metric in rm.scope_metrics().flat_map(|s| s.metrics()) {
            match metric.data() {
                AggregatedMetrics::U64(MetricData::Sum(s)) => {
                    for p in s.data_points() {
                        check(&mut p.attributes());
                    }
                }
                AggregatedMetrics::F64(MetricData::Gauge(g)) => {
                    for p in g.data_points() {
                        check(&mut p.attributes());
                    }
                }
                AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                    for p in g.data_points() {
                        check(&mut p.attributes());
                    }
                }
                _ => panic!("unexpected kind for {}", metric.name()),
            }
        }
        let expected: BTreeSet<String> = [
            OUTCOME, BY, KEY, RESULT, ACTIVE, KIND, SOURCE, OPERATION, EVENT, CLASS,
        ]
        .iter()
        .map(|k| k.to_string())
        .collect();
        assert_eq!(keys, expected);

        for (k, _) in rm.resource().iter() {
            let k = k.as_str();
            assert!(
                matches!(
                    k,
                    "service.name" | "service.version" | "service.instance.id"
                ) || k.starts_with("telemetry.sdk."),
                "resource attribute {k} is not allowed"
            );
        }

        let dump = format!("{rm:?}");
        for s in [user_id, fingerprint, subject] {
            assert!(!dump.contains(s), "exported data contains {s}");
        }
    }

    fn attrs<'a>(it: impl Iterator<Item = &'a KeyValue>) -> BTreeSet<(String, String)> {
        it.map(|kv| (kv.key.to_string(), kv.value.to_string()))
            .collect()
    }

    fn pair(k: &str, v: &str) -> (String, String) {
        (k.to_string(), v.to_string())
    }

    /// MNT-008 R-5: one call gives one histogram point carrying host, route and status.
    #[test]
    fn http_request_is_recorded() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        m.http_request(
            HostKind::Cert,
            RouteGroup::Signup,
            StatusClass::of(201),
            Duration::from_millis(30),
        );
        let rm = last(&provider, &exporter);
        let metric = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == HTTP_SERVER_DURATION)
            .expect("histogram exported");
        assert_eq!(metric.unit(), "s");
        let AggregatedMetrics::F64(MetricData::Histogram(h)) = metric.data() else {
            panic!("{HTTP_SERVER_DURATION} is not an f64 histogram");
        };
        let points: Vec<_> = h.data_points().collect();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].count(), 1);
        assert!((points[0].sum() - 0.03).abs() < 1e-9);
        assert_eq!(
            points[0].bounds().collect::<Vec<_>>(),
            HTTP_SERVER_DURATION_BOUNDARIES.to_vec()
        );
        assert_eq!(
            attrs(points[0].attributes()),
            BTreeSet::from([
                pair(HOST, "cert"),
                pair(ROUTE, "signup"),
                pair(STATUS, "2xx")
            ])
        );
        Metrics::noop().http_request(
            HostKind::Public,
            RouteGroup::Other,
            StatusClass::ServerError,
            Duration::ZERO,
        );
    }

    struct FakeSource;

    impl GaugeSource for FakeSource {
        fn pools(&self) -> Vec<PoolReading> {
            vec![
                PoolReading {
                    database: PoolDatabase::Index,
                    max: 10,
                    size: 7,
                    available: 3,
                    waiting: 2,
                },
                PoolReading {
                    database: PoolDatabase::Private,
                    max: 5,
                    size: 1,
                    available: 1,
                    waiting: 0,
                },
            ]
        }
        fn slow_hash(&self) -> SlowHashReading {
            SlowHashReading {
                in_use: 1,
                limit: 2,
            }
        }
    }

    /// MNT-008 R-6: a source's readings appear at collection as the five gauges.
    #[test]
    fn gauges_are_observed_from_source() {
        fn points(rm: &ResourceMetrics, name: &str) -> BTreeSet<(BTreeSet<(String, String)>, u64)> {
            let m = rm
                .scope_metrics()
                .flat_map(|s| s.metrics())
                .find(|m| m.name() == name)
                .unwrap_or_else(|| panic!("{name} exported"));
            let AggregatedMetrics::U64(MetricData::Gauge(g)) = m.data() else {
                panic!("{name} is not a u64 gauge");
            };
            g.data_points()
                .map(|p| (attrs(p.attributes()), p.value()))
                .collect()
        }
        let set = |pairs: &[(&str, &str)]| -> BTreeSet<(String, String)> {
            pairs.iter().map(|(k, v)| pair(k, v)).collect()
        };

        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let observers = m.observe(Arc::new(FakeSource));
        assert_eq!(observers.gauges.len(), 5);
        let rm = last(&provider, &exporter);
        assert_eq!(
            points(&rm, DB_POOL_CONNECTIONS),
            BTreeSet::from([
                (set(&[(DATABASE, "index"), (STATE, "in_use")]), 4),
                (set(&[(DATABASE, "index"), (STATE, "idle")]), 3),
                (set(&[(DATABASE, "private"), (STATE, "in_use")]), 0),
                (set(&[(DATABASE, "private"), (STATE, "idle")]), 1),
            ])
        );
        assert_eq!(
            points(&rm, DB_POOL_WAITING),
            BTreeSet::from([
                (set(&[(DATABASE, "index")]), 2),
                (set(&[(DATABASE, "private")]), 0)
            ])
        );
        assert_eq!(
            points(&rm, DB_POOL_MAX),
            BTreeSet::from([
                (set(&[(DATABASE, "index")]), 10),
                (set(&[(DATABASE, "private")]), 5)
            ])
        );
        assert_eq!(
            points(&rm, SLOW_HASH_IN_USE),
            BTreeSet::from([(set(&[]), 1)])
        );
        assert_eq!(
            points(&rm, SLOW_HASH_LIMIT),
            BTreeSet::from([(set(&[]), 2)])
        );

        let none = Metrics::noop().observe(Arc::new(FakeSource));
        assert!(none.gauges.is_empty());
    }

    #[test]
    fn audit_backlog_gauges_report_the_spool() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, AUDIT_SPOOL_BYTES), 0.0);
        assert_eq!(gauge(&rm, AUDIT_OLDEST_UNUPLOADED_AGE), 0.0);
        m.audit_backlog(4096, Some(Duration::from_secs(90)));
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, AUDIT_SPOOL_BYTES), 4096.0);
        assert_eq!(gauge(&rm, AUDIT_OLDEST_UNUPLOADED_AGE), 90.0);
        m.audit_backlog(0, None);
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, AUDIT_OLDEST_UNUPLOADED_AGE), 0.0);
    }

    #[test]
    fn index_rebuild_gauge_reports_last_rebuild() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let t = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        m.index_rebuild_finished(Duration::from_secs(3), t);
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, INDEX_REBUILD_DURATION), 3.0);
        assert_eq!(gauge(&rm, INDEX_REBUILD_LAST_SUCCESS), 1_800_000_000.0);

        let t2 = t + Duration::from_secs(60);
        m.index_rebuild_finished(Duration::from_millis(250), t2);
        let rm = last(&provider, &exporter);
        assert_eq!(gauge(&rm, INDEX_REBUILD_DURATION), 0.25);
        assert_eq!(gauge(&rm, INDEX_REBUILD_LAST_SUCCESS), 1_800_000_060.0);
    }

    /// FTR-024 R-5. The build gauges exist from the first export at zero, and the recorder
    /// replaces both.
    #[test]
    fn index_build_progress_gauges_report_and_replace() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let rm = last(&provider, &exporter);
        assert_eq!(u64_gauge(&rm, INDEX_BUILD_DONE), 0);
        assert_eq!(u64_gauge(&rm, INDEX_BUILD_TOTAL), 0);
        m.index_build_progress(250, 1000);
        let rm = last(&provider, &exporter);
        assert_eq!(u64_gauge(&rm, INDEX_BUILD_DONE), 250);
        assert_eq!(u64_gauge(&rm, INDEX_BUILD_TOTAL), 1000);
        m.index_build_progress(0, 0);
        let rm = last(&provider, &exporter);
        assert_eq!(u64_gauge(&rm, INDEX_BUILD_DONE), 0);
    }

    /// DEF-007: the three registry gauges exist from the first export (verified 1, the rehash
    /// gauges 0), and the recorders replace them.
    #[test]
    fn registry_gauges_primed() {
        fn verified(rm: &ResourceMetrics) -> u64 {
            let m = rm
                .scope_metrics()
                .flat_map(|s| s.metrics())
                .find(|m| m.name() == REGISTRY_VERIFIED)
                .expect("gauge exported");
            match m.data() {
                AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                    g.data_points().last().expect("a point").value()
                }
                _ => panic!("{REGISTRY_VERIFIED} is not a u64 gauge"),
            }
        }
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let rm = last(&provider, &exporter);
        assert_eq!(verified(&rm), 1);
        assert_eq!(gauge(&rm, REGISTRY_REHASH_DURATION), 0.0);
        assert_eq!(gauge(&rm, REGISTRY_REHASH_LAST_SUCCESS), 0.0);
        let t = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        m.registry_rehash_finished(Duration::from_secs(7), t);
        m.registry_verified(false);
        let rm = last(&provider, &exporter);
        assert_eq!(verified(&rm), 0);
        assert_eq!(gauge(&rm, REGISTRY_REHASH_DURATION), 7.0);
        assert_eq!(gauge(&rm, REGISTRY_REHASH_LAST_SUCCESS), 1_800_000_000.0);
    }

    fn u64_gauge(rm: &ResourceMetrics, name: &str) -> u64 {
        let m = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == name)
            .expect("gauge exported");
        match m.data() {
            AggregatedMetrics::U64(MetricData::Gauge(g)) => {
                g.data_points().last().expect("a point").value()
            }
            _ => panic!("{name} is not a u64 gauge"),
        }
    }

    fn u64_sum(rm: &ResourceMetrics, name: &str) -> u64 {
        let m = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == name)
            .expect("counter exported");
        match m.data() {
            AggregatedMetrics::U64(MetricData::Sum(s)) => s.data_points().map(|p| p.value()).sum(),
            _ => panic!("{name} is not a u64 counter"),
        }
    }

    fn u64_sum_where(rm: &ResourceMetrics, name: &str, key: &str, value: &str) -> u64 {
        let m = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == name)
            .expect("counter exported");
        match m.data() {
            AggregatedMetrics::U64(MetricData::Sum(s)) => s
                .data_points()
                .filter(|p| {
                    p.attributes()
                        .any(|kv| kv.key.as_str() == key && kv.value.as_str() == value)
                })
                .map(|p| p.value())
                .sum(),
            _ => panic!("{name} is not a u64 counter"),
        }
    }

    /// DEF-026 (R-5): the packing gauges and counter exist from the first export at 0, and a
    /// pass that succeeded or failed replaces or counts them.
    #[test]
    fn registry_pack_metrics_are_recorded() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let rm = last(&provider, &exporter);
        assert_eq!(u64_gauge(&rm, REGISTRY_LOOSE_OBJECTS), 0);
        assert_eq!(u64_gauge(&rm, REGISTRY_PACKS), 0);
        assert_eq!(gauge(&rm, REGISTRY_DISK_BYTES), 0.0);
        assert_eq!(gauge(&rm, REGISTRY_PACK_DURATION), 0.0);
        assert_eq!(gauge(&rm, REGISTRY_PACK_LAST_SUCCESS), 0.0);
        assert_eq!(u64_sum(&rm, REGISTRY_PACK_FAILURES), 0);
        let t = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        m.registry_pack_finished(Duration::from_millis(1500), t, 12, 3, 4096);
        m.registry_pack_failed();
        m.registry_pack_failed();
        let rm = last(&provider, &exporter);
        assert_eq!(u64_gauge(&rm, REGISTRY_LOOSE_OBJECTS), 12);
        assert_eq!(u64_gauge(&rm, REGISTRY_PACKS), 3);
        assert_eq!(gauge(&rm, REGISTRY_DISK_BYTES), 4096.0);
        assert_eq!(gauge(&rm, REGISTRY_PACK_DURATION), 1.5);
        assert_eq!(gauge(&rm, REGISTRY_PACK_LAST_SUCCESS), 1_800_000_000.0);
        assert_eq!(u64_sum(&rm, REGISTRY_PACK_FAILURES), 2);
        // FTR-025 (R-6): the objects a pass wrote, by how each was stored.
        m.registry_pack_objects(7, 5);
        m.registry_pack_objects(3, 0);
        let rm = last(&provider, &exporter);
        assert_eq!(u64_sum(&rm, REGISTRY_PACK_OBJECTS), 15);
        assert_eq!(
            u64_sum_where(
                &rm,
                REGISTRY_PACK_OBJECTS,
                STORED,
                PackStored::Delta.as_str()
            ),
            10
        );
        assert_eq!(
            u64_sum_where(
                &rm,
                REGISTRY_PACK_OBJECTS,
                STORED,
                PackStored::Full.as_str()
            ),
            5
        );
    }

    /// DEF-026 (R-5): the commit sync histogram is not primed, then has the boundaries above and
    /// counts each recorded commit in its bucket.
    #[test]
    fn registry_commit_sync_duration_is_recorded() {
        let (provider, exporter) = provider();
        let m = Metrics::new(&provider.meter("sigillr"));
        let find = |rm: &ResourceMetrics| {
            rm.scope_metrics()
                .flat_map(|s| s.metrics())
                .any(|m| m.name() == REGISTRY_COMMIT_SYNC_DURATION)
        };
        let rm = last(&provider, &exporter);
        assert!(!find(&rm), "not primed");
        m.registry_commit_sync(Duration::from_millis(3));
        m.registry_commit_sync(Duration::from_millis(40));
        let rm = last(&provider, &exporter);
        let metric = rm
            .scope_metrics()
            .flat_map(|s| s.metrics())
            .find(|m| m.name() == REGISTRY_COMMIT_SYNC_DURATION)
            .expect("histogram exported");
        assert_eq!(metric.unit(), "s");
        match metric.data() {
            AggregatedMetrics::F64(MetricData::Histogram(h)) => {
                let p = h.data_points().next().expect("one point");
                assert_eq!(p.count(), 2);
                assert_eq!(
                    p.bounds().collect::<Vec<_>>(),
                    REGISTRY_COMMIT_SYNC_BOUNDARIES
                );
                let counts: Vec<u64> = p.bucket_counts().collect();
                assert_eq!(counts[0], 1, "3 ms is in the first bucket");
                assert_eq!(counts[3], 1, "40 ms is in the (0.02, 0.05] bucket");
                assert!((p.sum() - 0.043).abs() < 1e-9);
            }
            _ => panic!("{REGISTRY_COMMIT_SYNC_DURATION} is not an f64 histogram"),
        }
    }

    #[test]
    fn noop_records_nothing_and_never_panics() {
        let m = Metrics::noop();
        m.registration(RegistrationOutcome::Accepted);
        m.revocation(RevokedBy::Ca);
        m.lookup(LookupKey::UserId, LookupResult::NotFound);
        m.index_rebuild_finished(Duration::ZERO, UNIX_EPOCH);
        m.logout_delivery(LogoutResult::NoUri);
        m.introspection(false);
        m.token_revocation(TokenKind::Refresh);
        m.second_factor_renewal();
        m.revocation_check(CheckSource::None, CheckResult::Unknown);
        m.ca_status_unknown_keys(1);
        m.ca_held_keys(1);
        m.hold_event(HoldEvent::Lifted);
        m.disable_event(DisableEvent::Completed);
        m.disable_backlog(0, 0);
        m.disable_purge_failure();
        m.kms_error(KmsOperation::Open);
        m.recovery(RecoveryResult::Lapsed);
        m.registry_pack_finished(Duration::ZERO, UNIX_EPOCH, 0, 0, 0);
        m.registry_pack_failed();
        m.registry_commit_sync(Duration::ZERO);
        m.did_request(DidOutcome::Ok);
        m.did_key_skipped(DidKeyKind::Ssh);
        m.nip05_request(Nip05Result::Hit);
        m.identity_parked();
        m.park_backlog(0);
        m.provisional_counts(0, 0);
    }
}

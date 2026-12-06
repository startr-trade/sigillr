//! sigillr-index: the disposable relational index (FEAT-012, ADR-0001).
//!
//! The index holds only what the registry repository says at one commit, in the PostgreSQL
//! schema `sigillr_index`, and can be dropped and rebuilt at any time. A full build goes into
//! `sigillr_index_next` ([`Index::prepare`]) and is swapped in at service start
//! ([`Index::ensure`]) or by an in-process [`Index::rebuild`]; after that, each registry commit
//! is applied incrementally ([`Index::apply`]). Every row is a pure function of the snapshot at
//! the recorded commit, whichever way it got there.
//!
//! The index never goes back (DEF-008): its live commit is a floor. An apply or a rebuild at a
//! head that does not descend from it is refused (`StoreError::RolledBack`, recorded in the
//! reader's integrity) and nothing is rebuilt; only a deliberate [`Index::discard`] (the
//! operator's `registry restore` or `adopt --from`) gives it up.

mod apply;
mod core;
pub mod directory;
pub mod disable;
mod dump;
mod key_alias;
mod memberships;
mod nip05;
mod parked;
pub mod profile;
mod projections;
mod query;
pub mod recovery;
mod schema;

#[doc(hidden)]
pub use schema::BuildOptions;

use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use secrecy::SecretString;
use sigillr_model::{
    CommitId, EffectiveKeyStatus, Fingerprint, IdentityRecord, KeyRecord, Kind, ParkedKey,
    ParkedRecord, Proofing, UserId,
};
use sigillr_pg::{DbConfigError, DbError, DbTls, Pool, PoolOptions, SearchPath};
use sigillr_store::{Reader, Registry, StoreError};
use sigillr_telemetry::{Metrics, Progress, StartPhase};
use time::OffsetDateTime;

pub use directory::tag_kind::{TagKind, aggregate_min, combo_min, tag_kind};
pub use directory::{CountryCount, Entry, Facet, Facets, Page, TagsPage};
pub use dump::IndexDump;
pub use memberships::{CurrentSpan, MembershipSpans, SPANS_MAX, ended_at};
pub use memberships::{
    DRILLDOWN_PAGE, EndedHow, EndedOrg, Filters, FormerCursor, FormerMember, FormerMembersPage,
    HitState, MEMBER_QUERY_MAX, MEMBER_QUERY_MIN, MemberCursor, MemberHit, MemberQuery, MemberRef,
    MemberRow, MemberSearchPage, MembersPage, MonthCount, MonthSeries, OrgEnd, PersonSpan,
    RoleCursor, Scope, Span, YearCount, history_spans, member_is_listed, member_search_terms,
    member_since,
};
pub use recovery::RecoveryId;

/// How the index reaches its database, and how it follows the registry.
#[derive(Debug)]
pub struct IndexConfig {
    /// The PostgreSQL URL (it carries a password; never logged).
    pub database_url: SecretString,
    /// Verified TLS to the database, or none (MNT-004).
    pub tls: DbTls,
    /// The pool's size (`SIGILLR_INDEX_MAX_CONNECTIONS`, default 10).
    pub max_connections: u32,
    /// How often [`Index::follow`] looks for a new head (`SIGILLR_INDEX_FOLLOW_INTERVAL`, 5 s).
    pub follow_interval: Duration,
    /// How long [`Index::catch_up`] may take (`SIGILLR_INDEX_CATCHUP_TIMEOUT`, 2 s).
    pub catchup_timeout: Duration,
}

impl IndexConfig {
    /// The configuration for `database_url` under `tls` with every other setting at its
    /// default.
    pub fn new(database_url: SecretString, tls: DbTls) -> IndexConfig {
        IndexConfig {
            database_url,
            tls,
            max_connections: 10,
            follow_interval: Duration::from_secs(5),
            catchup_timeout: Duration::from_secs(2),
        }
    }
}

/// Where the index stands.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexState {
    /// The registry commit the answers are read at.
    pub commit: CommitId,
    /// The commit of the last full build.
    pub built_from: CommitId,
    /// When the last full build finished.
    pub built_at: OffsetDateTime,
    /// How long it took.
    pub build_seconds: f64,
    /// When `commit` was applied.
    pub applied_at: OffsetDateTime,
}

/// What `sigillr index status` shows: the schemas present and where the live one stands.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexStatus {
    /// The schema hash of the live schema, if one was built.
    pub live_hash: Option<String>,
    /// The schema hash of a prepared next schema, if one exists.
    pub next_hash: Option<String>,
    /// The live index's state, if one was built.
    pub state: Option<IndexState>,
}

/// What a full build did.
#[derive(Debug, Clone, PartialEq)]
pub struct RebuildReport {
    /// The commit it was built at.
    pub commit: CommitId,
    /// Identities written.
    pub identities: u64,
    /// Keys written.
    pub keys: u64,
    /// How long it took, in seconds.
    pub seconds: f64,
    /// The seconds the database side spent waiting for the readers' batches (FTR-024): near the
    /// build's length when reading bounds it, near zero when the database does.
    pub waited_for_reads_seconds: f64,
}

/// An identity as the index answers it.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityView {
    /// The identity record.
    pub record: IdentityRecord,
    /// A pending recovery (FEAT-033's projection); `None` until then.
    pub pending_recovery: Option<serde_json::Value>,
    /// A pending disable, `{requested_at, effective_at}` (FEAT-036); `None` when none.
    pub pending_disable: Option<serde_json::Value>,
    /// When the profile was retired (FEAT-039's projection); `None` while it is active.
    pub profile_retired_at: Option<OffsetDateTime>,
}

/// The answer to a key lookup.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyAnswer {
    /// The key.
    pub key: KeyRecord,
    /// The identity it is bound to.
    pub identity: IdentityView,
    /// The commit the answer was read at.
    pub commit: CommitId,
    /// Whether the organisation that owns the key designates it for its forge (FTR-036).
    pub forge_attestation: bool,
}

/// How a key lookup matched (DEF-027).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMatch {
    /// A key's own fingerprint.
    Primary,
    /// A subkey the key lists.
    Subkey,
}

/// A key of a parked identity, as its tombstone holds it (FTR-022).
#[derive(Debug, Clone, PartialEq)]
pub struct ParkedKeyAnswer {
    /// The key as it was when parked.
    pub key: ParkedKey,
    /// The parked identity.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// Its proofing level when parked.
    pub proofing: Proofing,
    /// When it was parked.
    pub parked_at: OffsetDateTime,
    /// The key's last status: `lapsed`, `expired` or `revoked`.
    pub status: EffectiveKeyStatus,
    /// The commit the answer was read at.
    pub commit: CommitId,
}

/// A parked identity's tombstone (FTR-022).
#[derive(Debug, Clone, PartialEq)]
pub struct ParkedIdentityAnswer {
    /// The tombstone, its keys sorted by fingerprint.
    pub record: ParkedRecord,
    /// A recovery waiting for its deadline, as `IdentityView::pending_recovery` (a parked
    /// identity stays parked while it waits).
    pub pending_recovery: Option<serde_json::Value>,
    /// The commit the answer was read at.
    pub commit: CommitId,
}

/// The answer to an identity lookup.
#[derive(Debug, Clone, PartialEq)]
pub struct IdentityAnswer {
    /// The identity.
    pub identity: IdentityView,
    /// Its keys, sorted by fingerprint.
    pub keys: Vec<KeyRecord>,
    /// The commit the answer was read at.
    pub commit: CommitId,
}

/// Why the index cannot answer.
#[derive(Debug, thiserror::Error)]
pub enum IndexError {
    /// The database cannot be reached or refused a statement.
    #[error("the index database is unavailable: {0}")]
    Unavailable(DbError),
    /// The database URL or TLS setting is refused (no connection was tried).
    #[error("the index database setting is refused: {0}")]
    Config(DbConfigError),
    /// The index has never been built.
    #[error("the index is empty: it has never been built")]
    Empty,
    /// The live schema was built from other migrations than this binary's.
    #[error("the index schema {live} is not this binary's {mine}")]
    SchemaMismatch {
        /// The live schema's hash.
        live: String,
        /// [`Index::SCHEMA_HASH`].
        mine: String,
    },
    /// The index's commit is not an ancestor of the head.
    #[error("the index commit {index} is not an ancestor of {head}")]
    NotAncestor {
        /// The index's commit.
        index: CommitId,
        /// The head.
        head: CommitId,
    },
    /// The index did not catch up in time.
    #[error("the index is at {index}, behind {head}")]
    Behind {
        /// The index's commit.
        index: CommitId,
        /// The head.
        head: CommitId,
    },
    /// Reading the registry failed.
    #[error(transparent)]
    Store(StoreError),
    /// A row did not parse back into a record.
    #[error("corrupt index row: {0}")]
    Corrupt(String),
    /// A directory search with no term, or a term under 2 characters (FEAT-047).
    #[error("the search query is too short")]
    QueryTooShort,
    /// A member search query over 32 characters (FTR-034).
    #[error("the search query is too long")]
    QueryTooLong,
    /// `.sigillr/lifecycle.yaml` differs between the applied commit and the new one (FTR-022):
    /// the stored binding ends would be stale, so the index is rebuilt instead.
    #[error("the registry's lifecycle policy changed; the index is rebuilt")]
    PolicyChanged,
}

/// `Err(Store(NotVerified))` at once, without a query, when `reader` found an object that does
/// not match its content (DEF-007) or a head that went back (DEF-008): nothing more is read or
/// indexed from it.
fn refuse_not_verified(reader: &Reader) -> Result<(), IndexError> {
    match reader.integrity().not_verified() {
        Some(fault) => Err(IndexError::Store(StoreError::NotVerified { fault })),
        None => Ok(()),
    }
}

impl From<DbError> for IndexError {
    fn from(e: DbError) -> Self {
        // A missing schema or table means nothing was ever built there.
        if matches!(e.code(), Some("42P01" | "3F000")) {
            return IndexError::Empty;
        }
        IndexError::Unavailable(e)
    }
}

impl From<tokio_postgres::Error> for IndexError {
    fn from(e: tokio_postgres::Error) -> Self {
        IndexError::from(DbError::from(e))
    }
}

impl From<sigillr_pg::PoolError> for IndexError {
    fn from(e: sigillr_pg::PoolError) -> Self {
        IndexError::from(DbError::from(e))
    }
}

impl From<StoreError> for IndexError {
    fn from(e: StoreError) -> Self {
        IndexError::Store(e)
    }
}

/// The index: a pool on `sigillr_index`, and the single-flight applier. Cheap to clone.
#[derive(Clone)]
pub struct Index {
    inner: Arc<Inner>,
}

struct Inner {
    /// The inputs `reopen` makes a fresh pool from (URL, TLS, size).
    cfg: IndexConfig,
    pool: RwLock<Pool>,
    apply: tokio::sync::Mutex<()>,
    applied: tokio::sync::watch::Sender<Option<CommitId>>,
    metrics: Mutex<Metrics>,
    progress: Mutex<Progress>,
}

impl std::fmt::Debug for Index {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Index")
            .field("applied", &self.applied())
            .finish_non_exhaustive()
    }
}

/// The first wait between connection attempts; it doubles after each failure.
const RETRY_FIRST: Duration = Duration::from_millis(100);
/// The longest wait between connection attempts; once the next would be longer, give up.
const RETRY_MAX: Duration = Duration::from_secs(10);

impl Index {
    /// The hex SHA-256 of `migrations/*.sql`, concatenated in file-name order.
    pub const SCHEMA_HASH: &'static str = env!("SIGILLR_INDEX_SCHEMA_HASH");

    /// Opens the pool (every connection selects `sigillr_index`); no schema work. Retries
    /// with backoff from 100 ms, doubling, while the wait stays within 10 s.
    pub async fn connect(cfg: IndexConfig) -> Result<Index, IndexError> {
        let pool = open_pool(&cfg).await?;
        Ok(Index {
            inner: Arc::new(Inner {
                cfg,
                pool: RwLock::new(pool),
                apply: tokio::sync::Mutex::new(()),
                applied: tokio::sync::watch::Sender::new(None),
                metrics: Mutex::new(Metrics::noop()),
                progress: Mutex::new(Progress::new()),
            }),
        })
    }

    /// Records each finished full build on `metrics` (default: nothing).
    #[must_use]
    pub fn with_metrics(self, metrics: Metrics) -> Index {
        *self.inner.metrics.lock().unwrap_or_else(|p| p.into_inner()) = metrics;
        self
    }

    /// Bumps `progress` while a full build runs and its silent steps beat (FTR-024); default: a
    /// counter nobody reads.
    #[must_use]
    pub fn with_progress(self, progress: Progress) -> Index {
        *self
            .inner
            .progress
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = progress;
        self
    }

    fn hooks(&self) -> schema::BuildHooks {
        let metrics = self
            .inner
            .metrics
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let progress = self
            .inner
            .progress
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        schema::BuildHooks { metrics, progress }
    }

    fn progress(&self) -> Progress {
        self.inner
            .progress
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn built(&self, report: &RebuildReport) {
        let m = self
            .inner
            .metrics
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        m.index_rebuild_finished(Duration::from_secs_f64(report.seconds), SystemTime::now());
    }

    /// The state of the pool in use now (MNT-008): read from atomics, never blocks on the
    /// database.
    pub fn pool_status(&self) -> sigillr_pg::PoolStatus {
        sigillr_pg::status(&self.pool())
    }

    /// The statements the server holds prepared on one of the pool's connections (DEF-044): with
    /// `max_connections` 1, the connection every lookup used, so a test sees which lookups the
    /// server plans once per connection rather than once per request.
    #[doc(hidden)]
    pub async fn prepared_statements(&self) -> Result<Vec<String>, IndexError> {
        let c = self.pool().get().await?;
        let rows = c
            .query("SELECT statement FROM pg_prepared_statements", &[])
            .await?;
        rows.iter()
            .map(|r| r.try_get::<_, String>(0).map_err(IndexError::from))
            .collect()
    }

    /// The pool in use now.
    pub(crate) fn pool(&self) -> Pool {
        self.inner
            .pool
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// Replaces the pool after a swap, so no connection holds plans on the old tables.
    pub(crate) async fn reopen(&self) -> Result<(), IndexError> {
        let fresh = open_pool(&self.inner.cfg).await?;
        let old = {
            let mut slot = self.inner.pool.write().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *slot, fresh)
        };
        // Idle connections close now; the rest close as they come back.
        old.close();
        Ok(())
    }

    pub(crate) fn set_applied(&self, c: CommitId) {
        self.inner.applied.send_if_modified(|v| {
            let changed = *v != Some(c);
            *v = Some(c);
            changed
        });
    }

    /// The commit of the last apply, ensure or rebuild in this process (no query).
    pub fn applied(&self) -> Option<CommitId> {
        *self.inner.applied.borrow()
    }

    /// Every change of [`Index::applied`] (DEF-008's record task follows it).
    pub fn watch_applied(&self) -> tokio::sync::watch::Receiver<Option<CommitId>> {
        self.inner.applied.subscribe()
    }

    /// The live index's commit, whatever its schema hash; `None` if there is no live schema
    /// (DEF-008: the index never goes back past it).
    pub async fn floor(&self) -> Result<Option<CommitId>, IndexError> {
        let sql = format!("SELECT commit FROM {}.index_meta", schema::LIVE);
        let read = async {
            let c = self.pool().get().await?;
            let row = c.query_opt(sql.as_str(), &[]).await?;
            Ok::<_, IndexError>(row.map(|r| r.try_get::<_, String>(0)).transpose()?)
        };
        match read.await {
            Ok(Some(c)) => Ok(Some(schema::commit_id(c)?)),
            Ok(None) | Err(IndexError::Empty) => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// Drops `sigillr_index` and `sigillr_index_next` (the index is disposable, ADR-0001), under
    /// the apply mutex: a deliberate restore (DEF-008) discards an index that has seen the heads
    /// it gives up. The next start rebuilds it.
    pub async fn discard(&self) -> Result<(), IndexError> {
        let _guard = self.inner.apply.lock().await;
        let sql = format!(
            "DROP SCHEMA IF EXISTS {} CASCADE; DROP SCHEMA IF EXISTS {} CASCADE",
            schema::LIVE,
            schema::NEXT
        );
        self.pool().get().await?.batch_execute(&sql).await?;
        self.inner.applied.send_if_modified(|v| v.take().is_some());
        self.reopen().await?;
        tracing::warn!("index discarded; it is rebuilt at the next start");
        Ok(())
    }

    /// At service start: apply to `head` if the live schema is this binary's; else catch up
    /// and swap in a prepared next schema if it is this binary's; else rebuild.
    pub async fn ensure(&self, reader: &Reader, head: CommitId) -> Result<IndexState, IndexError> {
        refuse_not_verified(reader)?;
        let mut wait = RETRY_FIRST;
        loop {
            match self.ensure_once(reader, head).await {
                Err(IndexError::Unavailable(e)) if wait <= RETRY_MAX => {
                    tracing::warn!(error = %e, "index database unavailable; retrying");
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                }
                other => return other,
            }
        }
    }

    async fn ensure_once(&self, reader: &Reader, head: CommitId) -> Result<IndexState, IndexError> {
        let pool = self.pool();
        let live = schema::schema_hash_of(&pool, schema::LIVE).await?;
        if live.as_deref() == Some(Self::SCHEMA_HASH) {
            match self.apply(reader, head).await {
                Err(IndexError::PolicyChanged) => {
                    tracing::info!("the lifecycle policy changed; rebuilding the index");
                    self.rebuild(reader, head).await?;
                    return self.state().await;
                }
                other => return other,
            }
        }
        let next = schema::schema_hash_of(&pool, schema::NEXT).await?;
        if next.as_deref() == Some(Self::SCHEMA_HASH) {
            let _guard = self.inner.apply.lock().await;
            let progress = self.progress();
            progress.enter(StartPhase::Index);
            let _pulse = progress.pulse(BuildOptions::default().pulse_every);
            match apply::apply_in(&pool, schema::NEXT, reader, head).await {
                Ok(_) => {
                    schema::swap(&pool).await?;
                    self.reopen().await?;
                    self.set_applied(head);
                    return self.state().await;
                }
                Err(IndexError::PolicyChanged) => {
                    drop(_guard);
                    tracing::info!("the lifecycle policy changed; rebuilding the index");
                    self.rebuild(reader, head).await?;
                    return self.state().await;
                }
                Err(e) => return Err(e),
            }
        }
        tracing::info!(live = ?live, mine = Self::SCHEMA_HASH, "rebuilding the index");
        self.rebuild(reader, head).await?;
        self.state().await
    }

    /// A full build at `at` into `sigillr_index_next`, after verifying the chain up to `at`.
    /// It never swaps, so a running service is not disturbed; running it twice is safe.
    pub async fn prepare(
        &self,
        reader: &Reader,
        at: CommitId,
    ) -> Result<RebuildReport, IndexError> {
        refuse_not_verified(reader)?;
        reader.verify_chain(None, at)?;
        let report = schema::build(
            &self.pool(),
            reader,
            at,
            &self.hooks(),
            &BuildOptions::default(),
        )
        .await?;
        self.built(&report);
        Ok(report)
    }

    /// A full build at `at` and the swap, in this process. The open registry has already
    /// verified up to `at`, so the chain is not verified again.
    pub async fn rebuild(
        &self,
        reader: &Reader,
        at: CommitId,
    ) -> Result<RebuildReport, IndexError> {
        self.rebuild_with(reader, at, BuildOptions::default()).await
    }

    /// [`Index::rebuild`] with build options (FTR-024). Hidden: for tests and benches.
    #[doc(hidden)]
    pub async fn rebuild_with(
        &self,
        reader: &Reader,
        at: CommitId,
        opts: BuildOptions,
    ) -> Result<RebuildReport, IndexError> {
        refuse_not_verified(reader)?;
        let _guard = self.inner.apply.lock().await;
        self.rebuild_locked(reader, at, &opts).await
    }

    pub(crate) async fn rebuild_locked(
        &self,
        reader: &Reader,
        at: CommitId,
        opts: &BuildOptions,
    ) -> Result<RebuildReport, IndexError> {
        // never back past the live commit, whatever its schema hash (DEF-008)
        if let Some(i) = self.floor().await?
            && i != at
        {
            match reader.verify_chain(Some(i), at) {
                Ok(_) => {}
                Err(StoreError::NotFastForward { .. }) => {
                    return Err(IndexError::Store(reader.refuse_rollback(i, at)));
                }
                Err(e) => return Err(IndexError::Store(e)),
            }
        }
        let pool = self.pool();
        let hooks = self.hooks();
        let report = schema::build(&pool, reader, at, &hooks, opts).await?;
        self.built(&report);
        let _pulse = hooks.progress.pulse(opts.pulse_every);
        schema::swap(&pool).await?;
        self.reopen().await?;
        self.set_applied(at);
        Ok(report)
    }

    /// Applies the registry's changes from the index's commit to `to` (R-2), single-flight.
    /// If the index's commit is not an ancestor of `to`, the head went back: refused with
    /// `Store(RolledBack)`, recorded in `reader`'s integrity, and nothing is rebuilt (DEF-008).
    pub async fn apply(&self, reader: &Reader, to: CommitId) -> Result<IndexState, IndexError> {
        refuse_not_verified(reader)?;
        let _guard = self.inner.apply.lock().await;
        match apply::apply_in(&self.pool(), schema::LIVE, reader, to).await {
            Ok(state) => {
                self.set_applied(state.commit);
                Ok(state)
            }
            Err(IndexError::NotAncestor { index, head }) => {
                Err(IndexError::Store(reader.refuse_rollback(index, head)))
            }
            Err(e) => Err(e),
        }
    }

    /// [`Index::apply`] within the configured catch-up timeout; [`IndexError::Behind`] if it
    /// does not finish in time.
    pub async fn catch_up(
        &self,
        reader: &Reader,
        head: CommitId,
    ) -> Result<IndexState, IndexError> {
        match tokio::time::timeout(self.inner.cfg.catchup_timeout, self.apply(reader, head)).await {
            Ok(r) => r,
            Err(_) => {
                let index = match self.applied() {
                    Some(c) => c,
                    None => self.state().await?.commit,
                };
                Err(IndexError::Behind { index, head })
            }
        }
    }

    /// The live index's state. [`IndexError::SchemaMismatch`] if it was built from other
    /// migrations than this binary's.
    pub async fn state(&self) -> Result<IndexState, IndexError> {
        let (hash, state) = schema::read_meta(&self.pool()).await?;
        if hash != Self::SCHEMA_HASH {
            return Err(IndexError::SchemaMismatch {
                live: hash,
                mine: Self::SCHEMA_HASH.to_owned(),
            });
        }
        Ok(state)
    }

    /// The live and next schema hashes and the live state, without requiring them to be this
    /// binary's (for `sigillr index status`).
    pub async fn status(&self) -> Result<IndexStatus, IndexError> {
        let pool = self.pool();
        let live_hash = schema::schema_hash_of(&pool, schema::LIVE).await?;
        let next_hash = schema::schema_hash_of(&pool, schema::NEXT).await?;
        let state = match live_hash {
            Some(_) => Some(schema::read_meta(&pool).await?.1),
            None => None,
        };
        Ok(IndexStatus {
            live_hash,
            next_hash,
            state,
        })
    }

    /// In the background: every `follow_interval`, apply the registry's head if it moved.
    pub fn follow(&self, registry: Arc<Registry>) -> tokio::task::JoinHandle<()> {
        let ix = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(ix.inner.cfg.follow_interval);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // once the registry is not verified, the follower says so once and stays quiet
            // (Integrity has logged the object); apply then reads nothing
            let mut said_not_verified = false;
            loop {
                tick.tick().await;
                let head = registry.head();
                if ix.applied() == Some(head) {
                    continue;
                }
                match ix.apply(registry.reader(), head).await {
                    Ok(_) => {}
                    Err(IndexError::Store(StoreError::NotVerified { .. })) => {
                        if !said_not_verified {
                            said_not_verified = true;
                            tracing::warn!(%head, "index follow: the registry is not verified; stopped");
                        }
                    }
                    Err(IndexError::PolicyChanged) => {
                        tracing::info!(%head, "index follow: the lifecycle policy changed; rebuilding");
                        if let Err(e) = ix.rebuild(registry.reader(), head).await {
                            tracing::warn!(error = %e, %head, "index follow: rebuild failed; retrying");
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, %head, "index follow: apply failed; retrying");
                    }
                }
            }
        })
    }

    /// Every identity and key, sorted (tests only).
    #[doc(hidden)]
    pub async fn dump(&self) -> Result<IndexDump, IndexError> {
        dump::dump(&self.pool()).await
    }

    /// The key with fingerprint `fp`, its identity, and the commit read at (also when absent).
    pub async fn key(
        &self,
        fp: &sigillr_model::Fingerprint,
    ) -> Result<(Option<KeyAnswer>, CommitId), IndexError> {
        query::key(&self.pool(), fp).await
    }

    /// The key that lists `fp` as a subkey (FEAT-041's `key_alias`), with its identity, and the
    /// commit read at (also when absent).
    pub async fn key_by_subkey(
        &self,
        fp: &sigillr_model::Fingerprint,
    ) -> Result<(Option<KeyAnswer>, CommitId), IndexError> {
        key_alias::key_by_subkey(&self.pool(), fp).await
    }

    /// The first key any of `candidates` names, as a key's own fingerprint before any subkey and
    /// in the candidates' order within each, with its identity, and the commit read at (also when
    /// absent). One statement (DEF-027). An empty `candidates` is a caller error: not found.
    pub async fn key_by_any(
        &self,
        candidates: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), IndexError> {
        key_alias::key_by_any(&self.pool(), candidates).await
    }

    /// The `(user_id, fingerprint)` of every active key whose certificate has a CA issuer, ordered
    /// by fingerprint (for the revocation sweep).
    pub async fn active_ca_keys(&self) -> Result<Vec<(UserId, Fingerprint)>, IndexError> {
        query::active_ca_keys(&self.pool()).await
    }

    /// Every pending recovery whose `effective_after` is at or before `now` (FEAT-033's
    /// finaliser), ordered by user_id.
    pub async fn pending_recoveries_due(
        &self,
        now: OffsetDateTime,
    ) -> Result<Vec<(UserId, RecoveryId)>, IndexError> {
        recovery::due(&self.pool(), now).await
    }

    /// The identity `id` with its keys, and the commit read at (also when absent).
    pub async fn identity(
        &self,
        id: &UserId,
    ) -> Result<(Option<IdentityAnswer>, CommitId), IndexError> {
        query::identity(&self.pool(), id).await
    }

    /// The Nostr key `user` serves as a NIP-05 name (FEAT-044), and the commit read at (also
    /// when there is none): only while the name is on, a key is set and the identity is
    /// `active` or `disabling`.
    pub async fn nip05_pubkey(
        &self,
        user: &UserId,
    ) -> Result<(Option<String>, CommitId), IndexError> {
        nip05::pubkey(&self.pool(), user).await
    }

    /// The parked key `fp` with its tombstone's fields, and the commit read at (also when
    /// absent) (FTR-022).
    pub async fn parked_key(
        &self,
        fp: &Fingerprint,
    ) -> Result<(Option<ParkedKeyAnswer>, CommitId), IndexError> {
        parked::parked_key(&self.pool(), fp).await
    }

    /// The parked identity `id`'s tombstone, and the commit read at (also when absent)
    /// (FTR-022).
    pub async fn parked_identity(
        &self,
        id: &UserId,
    ) -> Result<(Option<ParkedIdentityAnswer>, CommitId), IndexError> {
        parked::parked_identity(&self.pool(), id).await
    }

    /// The active identities whose keys all stopped being valid at or before `cutoff`, oldest
    /// first, at most `limit` (FTR-022's park job).
    pub async fn park_candidates(
        &self,
        cutoff: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<UserId>, IndexError> {
        parked::park_candidates(&self.pool(), cutoff, limit).await
    }

    /// The active organisations `member` is listed by, ordered by the organisation's user_id,
    /// and the commit read at (FEAT-046).
    pub async fn memberships_of(
        &self,
        member: &UserId,
    ) -> Result<(Vec<MemberRef>, CommitId), IndexError> {
        memberships::memberships_of(&self.pool(), member).await
    }

    /// One page of the members of the active organisation `org`, ordered by user_id, after
    /// `after`; none for an identity that is not an active organisation (FEAT-046).
    pub async fn members_of(
        &self,
        org: &UserId,
        after: Option<&UserId>,
        limit: u32,
    ) -> Result<MembersPage, IndexError> {
        memberships::members_of(&self.pool(), org, after, limit).await
    }

    /// One page of the active organisation `org`'s former members (left, removed, or whose own
    /// identity ended), newest end first; `after` from the previous page (FTR-034).
    pub async fn former_members(
        &self,
        org: &UserId,
        after: Option<&FormerCursor>,
        limit: u32,
    ) -> Result<FormerMembersPage, IndexError> {
        memberships::former_members(&self.pool(), org, after, limit).await
    }

    /// The membership spans of `member` in the organisation `org` (FTR-036): the current
    /// membership, the ended spans (newest first, at most [`SPANS_MAX`]) and the organisation's
    /// status; `None` when `org` is not an organisation with a record. One statement.
    pub async fn membership_spans(
        &self,
        org: &UserId,
        member: &UserId,
    ) -> Result<Option<MembershipSpans>, IndexError> {
        memberships::membership_spans(&self.pool(), org, member).await
    }

    /// The organisations listing `member` that are disabling, disabled or retired, or were
    /// parked with the member listed (FTR-034).
    pub async fn ended_memberships_of(
        &self,
        member: &UserId,
    ) -> Result<(Vec<EndedOrg>, CommitId), IndexError> {
        memberships::ended_memberships_of(&self.pool(), member).await
    }

    /// The removals of `member` at or after `since` from active organisations that do not
    /// list the member now, newest first, at most 20 (FTR-034).
    pub async fn removed_memberships_of(
        &self,
        member: &UserId,
        since: OffsetDateTime,
    ) -> Result<(Vec<EndedOrg>, CommitId), IndexError> {
        memberships::removed_memberships_of(&self.pool(), member, since).await
    }

    /// Searches the members of `org` by user_id prefix or pseudonym words (FTR-034);
    /// `listed_by` as for `directory_search`.
    pub async fn search_members(
        &self,
        org: &UserId,
        q: &str,
        scope: Scope,
        after: Option<&MemberCursor>,
        limit: u32,
        listed_by: Option<OffsetDateTime>,
    ) -> Result<MemberSearchPage, IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        memberships::search_members(&self.pool(), org, q, scope, after, limit, listed_by).await
    }

    /// The years in which spans of `org` ended, newest first, with counts (FTR-034).
    pub async fn former_years(
        &self,
        org: &UserId,
        f: &Filters,
    ) -> Result<(Vec<YearCount>, CommitId), IndexError> {
        memberships::former_years(&self.pool(), org, f).await
    }

    /// The twelve months of `year` with the count of spans of `org` that ended in each
    /// (FTR-034).
    pub async fn former_months(
        &self,
        org: &UserId,
        year: i32,
        f: &Filters,
    ) -> Result<(Vec<MonthCount>, CommitId), IndexError> {
        memberships::former_months(&self.pool(), org, year, f).await
    }

    /// One page (at most 50) of the spans of `org` that ended in `year`-`month` (FTR-034).
    #[allow(clippy::too_many_arguments)]
    pub async fn former_month_page(
        &self,
        org: &UserId,
        year: i32,
        month: u8,
        f: &Filters,
        after: Option<&FormerCursor>,
        limit: u32,
    ) -> Result<FormerMembersPage, IndexError> {
        memberships::former_month_page(&self.pool(), org, year, month, f, after, limit).await
    }

    /// The current members of `org`, admins first, then by user_id (FTR-034).
    pub async fn members_by_role(
        &self,
        org: &UserId,
        joined_since: Option<OffsetDateTime>,
        after: Option<&RoleCursor>,
        limit: u32,
    ) -> Result<MembersPage, IndexError> {
        memberships::members_by_role(&self.pool(), org, joined_since, after, limit).await
    }

    /// Joins and endings of `org` per month for the 24 months ending with `now`'s (FTR-034).
    pub async fn org_timeline(
        &self,
        org: &UserId,
        now: OffsetDateTime,
    ) -> Result<(Vec<MonthSeries>, CommitId), IndexError> {
        memberships::org_timeline(&self.pool(), org, now).await
    }

    /// The memberships of `member` in active organisations over time (FTR-034).
    pub async fn person_timeline(
        &self,
        member: &UserId,
    ) -> Result<(Vec<PersonSpan>, CommitId), IndexError> {
        memberships::person_timeline(&self.pool(), member).await
    }

    /// One page of the active identities carrying `tag` (folded), of `kind` if given, ordered by
    /// user_id after `after`, at most `limit` (clamped to 1..=100), and the commit (FEAT-047).
    /// `listed_by`: `None` lists every active identity; `Some(t)` leaves out an identity created
    /// after `t` (FTR-031).
    pub async fn directory_by_tag(
        &self,
        tag: &str,
        kind: Option<Kind>,
        after: Option<&UserId>,
        limit: u32,
        listed_by: Option<OffsetDateTime>,
    ) -> Result<Page<Entry>, IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        directory::by_tag(&self.pool(), tag, kind, after, limit, listed_by).await
    }

    /// One page of the active identities whose pseudonym has, for each of the first 4 terms of
    /// `query`, a word starting with it; `QueryTooShort` for no term or a term under 2
    /// characters (FEAT-047). `listed_by` as for `directory_by_tag`.
    pub async fn directory_search(
        &self,
        query: &str,
        kind: Option<Kind>,
        after: Option<&UserId>,
        limit: u32,
        listed_by: Option<OffsetDateTime>,
    ) -> Result<Page<Entry>, IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        directory::search(&self.pool(), query, kind, after, limit, listed_by).await
    }

    /// The tags with the most active identities and their counts, at most `limit` (clamped to
    /// 1..=200), and the commit (FEAT-047). `listed_by`: `Some(t)` counts only identities created
    /// at or before `t` (FTR-031).
    pub async fn directory_top_tags(
        &self,
        limit: u32,
        listed_by: Option<OffsetDateTime>,
    ) -> Result<(Vec<(String, i64)>, CommitId), IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        directory::top_tags(&self.pool(), limit, listed_by).await
    }

    /// One page of the active identities carrying every tag of `tags` (1 to 3, folded, distinct),
    /// by user_id after `after`, at most `limit` (clamped to 1..=100), and the commit (FTR-035).
    /// A combination of two or more tags holding fewer identities than `combo_min` lists none and
    /// answers `suppressed`. `listed_by` as for `directory_by_tag`.
    pub async fn directory_by_tags(
        &self,
        tags: &[String],
        kind: Option<Kind>,
        after: Option<&UserId>,
        limit: u32,
        listed_by: Option<OffsetDateTime>,
    ) -> Result<TagsPage, IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        directory::by_tags(&self.pool(), tags, kind, after, limit, listed_by).await
    }

    /// The tags that narrow the selection `tags` (1 to 3), each with the identities that would
    /// remain, and the size of the selection (FTR-035). Nothing is counted (`too_broad`) when the
    /// smallest selected tag holds more than `scan_max` identities. `listed_by` as above.
    pub async fn directory_facets(
        &self,
        tags: &[String],
        listed_by: Option<OffsetDateTime>,
        scan_max: u32,
    ) -> Result<Facets, IndexError> {
        self.directory_facets_within(tags, listed_by, scan_max, directory::FACET_TIMEOUT_MS)
            .await
    }

    /// `directory_facets` with the counting statement cut off after `timeout_ms` milliseconds: a
    /// cut-off statement is `Unavailable`.
    pub async fn directory_facets_within(
        &self,
        tags: &[String],
        listed_by: Option<OffsetDateTime>,
        scan_max: u32,
        timeout_ms: u32,
    ) -> Result<Facets, IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        directory::facets(&self.pool(), tags, listed_by, scan_max, timeout_ms).await
    }

    /// The countries (`geo:` tags) with at least 10 listed identities, most first then by code,
    /// and the commit (FTR-035). `listed_by` as for `directory_by_tag`.
    pub async fn directory_country_counts(
        &self,
        listed_by: Option<OffsetDateTime>,
    ) -> Result<(Vec<CountryCount>, CommitId), IndexError> {
        let listed_by = listed_by.map(OffsetDateTime::unix_timestamp);
        directory::country_counts(&self.pool(), listed_by).await
    }
}

/// A pool whose connections select `sigillr_index`, retrying the first connection with
/// backoff. A refused setting is not retried, and neither is a TLS refusal: a certificate that
/// does not verify does not heal by waiting.
async fn open_pool(cfg: &IndexConfig) -> Result<Pool, IndexError> {
    let pool = sigillr_pg::pool(
        &cfg.database_url,
        &cfg.tls,
        PoolOptions {
            name: "index",
            max_size: cfg.max_connections as usize,
            search_path: SearchPath::AfterConnect("SET search_path = sigillr_index, pg_catalog"),
        },
    )
    .map_err(IndexError::Config)?;
    let mut wait = RETRY_FIRST;
    loop {
        match sigillr_pg::first_connection(&pool).await {
            Ok(_first) => return Ok(pool),
            Err(e) if e.is_tls_refusal() => return Err(IndexError::Unavailable(e)),
            Err(e) if wait <= RETRY_MAX => {
                tracing::warn!(error = %e, "index database unreachable; retrying");
                tokio::time::sleep(wait).await;
                wait *= 2;
            }
            Err(e) => return Err(IndexError::Unavailable(e)),
        }
    }
}

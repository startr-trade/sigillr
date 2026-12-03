//! The schema: the embedded migrations, the full build into `sigillr_index_next`, and the swap.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use sigillr_model::{CommitId, LifecyclePolicy, ParkedRecord, UserId};
use sigillr_pg::{Pool, Row};
use sigillr_store::{IdentityDir, Reader, StoreError};
use sigillr_telemetry::{Metrics, Progress, StartPhase};
use time::OffsetDateTime;

use crate::{Index, IndexError, IndexState, RebuildReport, projections};

/// The schema the service reads.
pub(crate) const LIVE: &str = "sigillr_index";
/// The schema a full build goes into before the swap.
pub(crate) const NEXT: &str = "sigillr_index_next";
/// The live schema's name during the swap.
const OLD: &str = "sigillr_index_old";

/// Identities per insert batch (a placeholder until `rebuild_at_size` is measured).
const BATCH: usize = 1000;
/// Progress is logged every this many identities.
const PROGRESS_EVERY: u64 = 10_000;

/// `migrations/*.sql` in file-name order: (file name, DDL).
pub(crate) const MIGRATIONS: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/migrations.rs"));

/// The schema hash recorded in `schema`'s `index_meta`, or `None` if nothing was built there.
pub(crate) async fn schema_hash_of(
    pool: &Pool,
    schema: &str,
) -> Result<Option<String>, IndexError> {
    let sql = format!("SELECT schema_hash FROM {schema}.index_meta");
    // With tokio-postgres a missing schema or table (42P01, 3F000) arrives at prepare time,
    // under the same code, and maps to `Empty` the same way.
    let read = async {
        let c = pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[]).await?;
        Ok::<_, IndexError>(row.map(|r| r.try_get::<_, String>(0)).transpose()?)
    };
    match read.await {
        Ok(h) => Ok(h),
        Err(IndexError::Empty) => Ok(None),
        Err(other) => Err(other),
    }
}

/// The live `index_meta`: its schema hash and the state.
pub(crate) async fn read_meta(pool: &Pool) -> Result<(String, IndexState), IndexError> {
    let c = pool.get().await?;
    let st = c
        .prepare_cached(
            "SELECT schema_hash, commit, built_from, built_at, build_seconds, applied_at \
             FROM index_meta",
        )
        .await?;
    let row = c.query_opt(&st, &[]).await?.ok_or(IndexError::Empty)?;
    Ok((row.try_get("schema_hash")?, state_from_row(&row)?))
}

pub(crate) fn state_from_row(row: &Row) -> Result<IndexState, IndexError> {
    Ok(IndexState {
        commit: commit_id(row.try_get("commit")?)?,
        built_from: commit_id(row.try_get("built_from")?)?,
        built_at: row.try_get("built_at")?,
        build_seconds: row.try_get("build_seconds")?,
        applied_at: row.try_get("applied_at")?,
    })
}

pub(crate) fn commit_id(s: String) -> Result<CommitId, IndexError> {
    s.parse()
        .map_err(|_| IndexError::Corrupt(format!("bad commit id `{s}`")))
}

/// Reader threads of a full build, at most.
pub(crate) const BUILD_THREADS_MAX: usize = 4;

/// How a full build runs; `Default` is what the service uses. Hidden: for tests and benches.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct BuildOptions {
    /// Reader threads; `None`: `min(available_parallelism, BUILD_THREADS_MAX)`.
    pub threads: Option<usize>,
    /// The beat of a silent step.
    pub pulse_every: Duration,
    /// A pause before `ANALYZE`, so a test can make the final step slow.
    pub final_step_delay: Duration,
}

impl Default for BuildOptions {
    fn default() -> Self {
        BuildOptions {
            threads: None,
            pulse_every: Duration::from_secs(10),
            final_step_delay: Duration::ZERO,
        }
    }
}

/// What a full build reports to: the metrics and the start's progress counter.
pub(crate) struct BuildHooks {
    pub metrics: Metrics,
    pub progress: Progress,
}

type Batch = Result<
    (
        Vec<IdentityDir>,
        Vec<(ParkedRecord, Option<serde_json::Value>)>,
        Vec<(UserId, Vec<UserId>)>,
    ),
    StoreError,
>;

fn join_error(e: tokio::task::JoinError) -> IndexError {
    IndexError::Corrupt(format!("an index build reader stopped: {e}"))
}

/// A full build at `at` into `sigillr_index_next`, in one transaction: drop and recreate the
/// schema, run the migrations, insert every identity in batches that up to four reader threads
/// hand over as they read them, record `index_meta`, analyse. Steps that write no identity beat
/// the progress counter on a timer.
pub(crate) async fn build(
    pool: &Pool,
    reader: &Reader,
    at: CommitId,
    hooks: &BuildHooks,
    opts: &BuildOptions,
) -> Result<RebuildReport, IndexError> {
    let started = Instant::now();
    let progress = &hooks.progress;
    progress.enter(StartPhase::Index);
    let (ids, policy): (Arc<[UserId]>, Option<LifecyclePolicy>) = {
        let _pulse = progress.pulse(opts.pulse_every);
        let r = reader.clone();
        let (ids, policy) = tokio::task::spawn_blocking(move || {
            let snap = r.snapshot(at)?;
            Ok::<_, StoreError>((snap.user_ids()?, snap.lifecycle()?))
        })
        .await
        .map_err(join_error)??;
        (ids.into(), policy)
    };
    let total = ids.len() as u64;
    progress.set_total(total);
    hooks.metrics.index_build_progress(0, total);
    let threads = opts
        .threads
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map_or(1, std::num::NonZero::get)
                .min(BUILD_THREADS_MAX)
        })
        .max(1);
    tracing::info!(identities = total, threads, "index build started");

    // Taking a connection, dropping the old next schema and running the migrations write no
    // identity either.
    let setup_pulse = progress.pulse(opts.pulse_every);
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    tx.batch_execute(&format!(
        "DROP SCHEMA IF EXISTS {NEXT} CASCADE; CREATE SCHEMA {NEXT}; \
         SET LOCAL search_path = {NEXT}, pg_catalog"
    ))
    .await?;
    for (name, ddl) in MIGRATIONS {
        tx.batch_execute(ddl).await.map_err(|e| {
            tracing::error!(migration = name, error = %e, "index migration failed");
            IndexError::from(e)
        })?;
    }

    drop(setup_pulse);

    let chunks = ids.len().div_ceil(BATCH);
    let (send, mut recv) = tokio::sync::mpsc::channel::<Batch>(2 * threads);
    let cursor = Arc::new(AtomicUsize::new(0));
    let mut readers = tokio::task::JoinSet::new();
    for _ in 0..threads {
        let (reader, ids, cursor, send) = (
            reader.clone(),
            Arc::clone(&ids),
            Arc::clone(&cursor),
            send.clone(),
        );
        readers.spawn_blocking(move || read_chunks(&reader, at, &ids, &cursor, chunks, &send));
    }
    drop(send);

    let (mut identities, mut keys) = (0u64, 0u64);
    let mut waited = Duration::ZERO;
    let mut failure: Option<IndexError> = None;
    loop {
        let waiting = Instant::now();
        let Some(batch) = recv.recv().await else {
            break;
        };
        waited += waiting.elapsed();
        let (dirs, parked, parked_members) = match batch {
            Ok(b) => b,
            Err(e) => {
                failure = Some(e.into());
                break;
            }
        };
        let before = identities / PROGRESS_EVERY;
        let n = dirs.len() as u64;
        if let Err(e) =
            projections::insert(&tx, &dirs, &parked, &parked_members, policy.as_ref()).await
        {
            failure = Some(e);
            break;
        }
        identities += n;
        keys += dirs.iter().map(|d| d.keys.len() as u64).sum::<u64>();
        progress.add(n + parked.len() as u64);
        hooks.metrics.index_build_progress(identities, total);
        if identities / PROGRESS_EVERY > before {
            let elapsed = started.elapsed().as_secs_f64().max(f64::EPSILON);
            let rate = identities as f64 / elapsed;
            let eta = total.saturating_sub(identities) as f64 / rate.max(f64::EPSILON);
            tracing::info!(
                identities,
                total,
                rate_per_s = rate.round() as u64,
                eta_s = eta.round() as u64,
                "index build progress"
            );
        }
    }
    // The readers stop at their next send once the receiver is gone.
    drop(recv);
    while let Some(done) = readers.join_next().await {
        done.map_err(join_error)?;
    }
    if let Some(e) = failure {
        return Err(e);
    }

    let _pulse = progress.pulse(opts.pulse_every);
    if !opts.final_step_delay.is_zero() {
        tokio::time::sleep(opts.final_step_delay).await;
    }
    let seconds = started.elapsed().as_secs_f64();
    let now = OffsetDateTime::now_utc();
    let st = tx
        .prepare_cached(
            "INSERT INTO index_meta (schema_hash, commit, built_from, built_at, build_seconds, applied_at) \
             VALUES ($1, $2, $2, $3, $4, $3)",
        )
        .await?;
    tx.execute(&st, &[&Index::SCHEMA_HASH, &at.to_string(), &now, &seconds])
        .await?;
    tx.batch_execute("ANALYZE").await?;
    tx.commit().await?;
    let waited_s = waited.as_secs_f64();
    tracing::info!(%at, identities, keys, seconds, threads, waited_s, "index built");
    Ok(RebuildReport {
        commit: at,
        identities,
        keys,
        seconds,
        waited_for_reads_seconds: waited_s,
    })
}

/// One reader thread: takes the next chunk number, reads its identities from its own snapshot
/// (a missing directory is skipped) and sends the batch, until the chunks are taken, a read
/// fails (the error is sent) or the receiver is gone.
fn read_chunks(
    reader: &Reader,
    at: CommitId,
    ids: &[UserId],
    cursor: &AtomicUsize,
    chunks: usize,
    send: &tokio::sync::mpsc::Sender<Batch>,
) {
    let snapshot = match reader.snapshot(at) {
        Ok(s) => s,
        Err(e) => {
            let _ = send.blocking_send(Err(e));
            return;
        }
    };
    loop {
        let n = cursor.fetch_add(1, Ordering::Relaxed);
        if n >= chunks {
            return;
        }
        let chunk = &ids[n * BATCH..ids.len().min((n + 1) * BATCH)];
        let mut dirs = Vec::with_capacity(chunk.len());
        let mut parked = Vec::new();
        let mut parked_members = Vec::new();
        for id in chunk {
            // a directory without identity.yaml may be a parked one (FTR-022)
            let read = snapshot.identity(id).and_then(|d| match d {
                Some(d) => Ok((Some(d), None)),
                None => snapshot.parked(id).and_then(|p| match p {
                    Some(p) => Ok((
                        None,
                        Some((p, crate::recovery::pending_of(&snapshot.ops_of(id)?))),
                    )),
                    None => Ok((None, None)),
                }),
            });
            match read {
                Ok((Some(d), _)) => dirs.push(d),
                Ok((None, Some(p))) => {
                    parked_members.push((
                        p.0.user_id.clone(),
                        crate::memberships::parked_members(reader, &p.0),
                    ));
                    parked.push(p);
                }
                Ok((None, None)) => {}
                Err(e) => {
                    let _ = send.blocking_send(Err(e));
                    return;
                }
            }
        }
        if send
            .blocking_send(Ok((dirs, parked, parked_members)))
            .is_err()
        {
            return;
        }
    }
}

/// Swaps `sigillr_index_next` in as `sigillr_index`, in one transaction, and drops the old.
pub(crate) async fn swap(pool: &Pool) -> Result<(), IndexError> {
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    let st = tx
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)")
        .await?;
    let live_exists: bool = tx.query_one(&st, &[&LIVE]).await?.try_get(0)?;
    let mut sql = String::new();
    if live_exists {
        sql.push_str(&format!("ALTER SCHEMA {LIVE} RENAME TO {OLD}; "));
    }
    sql.push_str(&format!(
        "ALTER SCHEMA {NEXT} RENAME TO {LIVE}; DROP SCHEMA IF EXISTS {OLD} CASCADE"
    ));
    tx.batch_execute(&sql).await?;
    tx.commit().await?;
    Ok(())
}

//! The running service's composition (FEAT-022): the registry, the index and the private store,
//! opened from a [`Config`] in order, with the one write path every item mounts on.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use sigillr_index::{Index, IndexError};
use sigillr_model::UserId;
use sigillr_private::{PrivateError, PrivateStore};
use sigillr_store::{Committed, Edit, Registry, StoreError};
use time::OffsetDateTime;

use crate::config::{Config, ConfigError};

/// How often the private store's ended grants are purged.
const PURGE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);

/// Why the service did not start.
#[derive(Debug)]
pub enum StartError {
    /// The configuration was refused (exit 78).
    Config(ConfigError),
    /// The registry could not be opened, e.g. `Locked` or a foreign commit (exit 1).
    Registry(StoreError),
    /// The index database stayed unreachable, or the index could not be brought up (exit 1).
    Index(IndexError),
    /// The private store's connection settings were refused (exit 1).
    Private(PrivateError),
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::Config(e) => write!(f, "{e}"),
            StartError::Registry(e) => write!(f, "cannot open the registry: {e}"),
            StartError::Index(e) => write!(f, "cannot bring up the index: {e}"),
            StartError::Private(e) => write!(f, "cannot reach the private store: {e}"),
        }
    }
}

impl std::error::Error for StartError {}

impl From<ConfigError> for StartError {
    fn from(e: ConfigError) -> Self {
        StartError::Config(e)
    }
}

/// The process exit code for a start-up failure: configuration 78 (EX_CONFIG), anything else 1.
pub fn exit_code(e: &StartError) -> i32 {
    match e {
        StartError::Config(_) => 78,
        StartError::Registry(_) | StartError::Index(_) | StartError::Private(_) => 1,
    }
}

/// Whether the service can answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    /// The registry is open and its head readable.
    pub registry: bool,
    /// The index is reachable and caught up to the registry's head within the catch-up timeout.
    pub index: bool,
    /// The private store is reachable and migrated (reported; not required).
    pub private: bool,
    /// One line per part that is not ready, saying why.
    pub problems: Vec<String>,
}

impl Readiness {
    /// Ready when the registry and the index are; the private store is not required.
    pub fn ready(&self) -> bool {
        self.registry && self.index
    }
}

/// The composed service. Cheap to clone.
#[derive(Clone)]
pub struct Service {
    /// The configuration, read once.
    pub config: Arc<Config>,
    /// The registry repository.
    pub registry: Arc<Registry>,
    /// The disposable index.
    pub index: Index,
    /// The private store.
    pub private: PrivateStore,
}

impl Service {
    /// Opens the registry (on a blocking thread), connects the index and brings it to the
    /// registry's head, prepares the private store without connecting and checks its migrations (an
    /// unreachable or unmigrated store is logged, not fatal), then spawns the index follower and the daily purge.
    pub async fn start(config: Config) -> Result<Service, StartError> {
        let reg_cfg = config.registry.clone();
        let registry = tokio::task::spawn_blocking(move || Registry::open(&reg_cfg))
            .await
            .unwrap_or_else(|e| rethrow(e))
            .map_err(StartError::Registry)?;
        let registry = Arc::new(registry);

        let index_cfg = sigillr_index::IndexConfig {
            database_url: config.index.database_url.clone(),
            max_connections: config.index.max_connections,
            follow_interval: config.index.follow_interval,
            catchup_timeout: config.index.catchup_timeout,
        };
        let index = Index::connect(index_cfg).await.map_err(StartError::Index)?;
        let state = index
            .ensure(registry.reader(), registry.head())
            .await
            .map_err(StartError::Index)?;
        tracing::info!(commit = %state.commit, "index ready");

        // Lazy: an unreachable private store does not stop start-up (readiness reports it).
        let private =
            PrivateStore::connect_lazy(config.private.clone()).map_err(StartError::Private)?;
        if let Err(e) = private.check_migrated().await {
            tracing::error!(error = %e, "private store not migrated; the OIDC routes answer 503");
        }

        index.follow(Arc::clone(&registry));
        let purger = private.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PURGE_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match purger.purge(OffsetDateTime::now_utc()).await {
                    Ok(n) => tracing::info!(deleted = n, "purged ended grants"),
                    Err(e) => tracing::warn!(error = %e, "purge of ended grants failed"),
                }
            }
        });

        Ok(Service {
            config: Arc::new(config),
            registry,
            index,
            private,
        })
    }

    /// The one write path: commits `f`'s edit for `user_id` on a blocking thread, then applies
    /// the new head to the index. An apply failure is logged and left to the follower.
    pub async fn commit_and_index<F>(&self, user_id: &UserId, f: F) -> Result<Committed, StoreError>
    where
        F: FnOnce(&mut Edit<'_>) -> Result<(), StoreError> + Send + 'static,
    {
        let registry = Arc::clone(&self.registry);
        let user_id = user_id.clone();
        let committed = tokio::task::spawn_blocking(move || {
            registry.commit(&user_id, OffsetDateTime::now_utc(), f)
        })
        .await
        .unwrap_or_else(|e| rethrow(e))?;
        if let Err(e) = self
            .index
            .apply(self.registry.reader(), committed.commit)
            .await
        {
            tracing::warn!(error = %e, commit = %committed.commit, "index apply after commit failed; the follower retries");
        }
        Ok(committed)
    }

    /// The registry open and readable; the index reachable and no more than the catch-up
    /// timeout behind its head; the private store reported but not required.
    pub async fn readiness(&self) -> Readiness {
        let mut problems = Vec::new();
        let registry = match self.registry.reader().head() {
            Ok(_) => true,
            Err(e) => {
                problems.push(format!("registry: {e}"));
                false
            }
        };
        let head = self.registry.head();
        let index = match self.index.state().await {
            Ok(s) if s.commit == head => true,
            Ok(_) => match self.index.catch_up(self.registry.reader(), head).await {
                Ok(_) => true,
                Err(e) => {
                    problems.push(format!("index: {e}"));
                    false
                }
            },
            Err(e) => {
                problems.push(format!("index: {e}"));
                false
            }
        };
        let private = match self.private.check_migrated().await {
            Ok(()) => true,
            Err(e) => {
                problems.push(format!("private store: {e}"));
                false
            }
        };
        Readiness {
            registry,
            index,
            private,
            problems,
        }
    }
}

/// Re-raises a blocking task's panic on the caller.
fn rethrow(e: tokio::task::JoinError) -> ! {
    match e.try_into_panic() {
        Ok(p) => std::panic::resume_unwind(p),
        Err(e) => panic!("blocking task did not finish: {e}"),
    }
}

//! The hourly job `oidc-gc`: deletes expired codes, authorisation transactions, replay entries
//! and old access-token rows ([`sigillr_private::PrivateStore::oidc_gc`]). The scheduler runs it
//! under its advisory lock `job:oidc-gc`; deletion is idempotent.

use std::sync::Arc;

use sigillr_account::{Job, JobError};
use sigillr_model::Clock;
use sigillr_private::PrivateStore;

/// The job's name.
pub const GC_JOB: &str = "oidc-gc";

/// The hourly job `oidc-gc`.
pub fn gc_job(store: PrivateStore, clock: Arc<dyn Clock>) -> Job {
    Job {
        name: GC_JOB,
        every: std::time::Duration::from_secs(3600),
        run: Arc::new(move || {
            let store = store.clone();
            let clock = Arc::clone(&clock);
            Box::pin(async move {
                store
                    .oidc_gc(clock.now())
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
    }
}

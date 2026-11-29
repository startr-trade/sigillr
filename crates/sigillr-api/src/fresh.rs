//! The catch-up guard: before answering, the index has applied the registry head this process
//! sees, so a revocation shows from the next answer on even if the write path's own apply failed.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use sigillr_index::IndexError;
use sigillr_store::StoreError;

use crate::ApiState;
use crate::answer::Problem;

/// Makes the index catch up to the registry head, within the catch-up timeout.
pub(crate) async fn fresh(s: &ApiState) -> Result<(), Problem> {
    // a registry found not to match its content answers nothing, even from an index at its
    // head (DEF-007)
    if s.reader.integrity().not_verified().is_some() {
        return Err(Problem::registry_not_verified());
    }
    // the head is read through the floor (DEF-008): one that went back is not verified
    let head = s.reader.head().map_err(|e| match e {
        StoreError::NotVerified { .. } | StoreError::RolledBack { .. } => {
            Problem::registry_not_verified()
        }
        e => {
            tracing::error!(error = %e, "registry head unreadable");
            Problem::index_unavailable()
        }
    })?;
    if s.index.applied() == Some(head) {
        return Ok(());
    }
    match tokio::time::timeout(s.catchup_timeout, s.index.catch_up(&s.reader, head)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(index_problem(&e)),
        Err(_) => Err(Problem::index_behind()),
    }
}

/// The problem an index failure answers with.
pub(crate) fn index_problem(e: &IndexError) -> Problem {
    match e {
        IndexError::Behind { .. } => Problem::index_behind(),
        IndexError::Store(
            StoreError::NotVerified { .. }
            | StoreError::ObjectMismatch { .. }
            | StoreError::RolledBack { .. },
        ) => Problem::registry_not_verified(),
        // a row's text may hold the identifiers asked about, which logs never carry
        IndexError::Corrupt(_) => {
            tracing::error!("index cannot answer: corrupt index row");
            Problem::index_unavailable()
        }
        e => {
            tracing::error!(error = %e, "index cannot answer");
            Problem::index_unavailable()
        }
    }
}

//! The catch-up guard: before answering, the lookup source is at the registry head this process
//! sees (online, the index has applied it), so a revocation shows from the next answer on even if
//! the write path's own apply failed.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use sigillr_index::IndexError;
use sigillr_model::CommitId;
use sigillr_store::{Reader, StoreError};

use crate::ApiState;
use crate::answer::Problem;

/// Before answering: the registry is verified and the lookup source is as current as it can be
/// (the index caught up online, the verified clone on a mirror).
pub(crate) async fn fresh(s: &ApiState) -> Result<(), Problem> {
    s.source.fresh().await
}

/// The registry head, read through the reader's floor; both lookup sources use it.
pub(crate) fn verified_head(reader: &Reader) -> Result<CommitId, Problem> {
    // a registry found not to match its content answers nothing, even from an index at its
    // head (DEF-007)
    if reader.integrity().not_verified().is_some() {
        return Err(Problem::registry_not_verified());
    }
    // the head is read through the floor (DEF-008): one that went back is not verified
    reader.head().map_err(|e| match e {
        StoreError::NotVerified { .. } | StoreError::RolledBack { .. } => {
            Problem::registry_not_verified()
        }
        e => {
            tracing::error!(error = %e, "registry head unreadable");
            Problem::index_unavailable()
        }
    })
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

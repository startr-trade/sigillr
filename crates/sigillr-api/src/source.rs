//! Where lookups read from (FTR-002): the relational index online ([`IndexSource`]), or a
//! verified clone of the registry on a mirror. The handlers read only through
//! [`ApiState::source`](crate::ApiState::source), so both give the same answer for the same
//! commit.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use std::time::Duration;

use sigillr_index::{IdentityAnswer, Index, KeyAnswer, KeyMatch};
use sigillr_model::{CommitId, Fingerprint, UserId};
use sigillr_store::Reader;

use crate::answer::Problem;
use crate::fresh::{index_problem, verified_head};

/// What a lookup reads: implemented by the index (online) and by a registry snapshot (mirror).
#[tonic::async_trait]
pub trait LookupSource: Send + Sync {
    /// Before answering: the registry is verified, and the source is as current as it can be.
    async fn fresh(&self) -> Result<(), Problem>;
    /// The first key any candidate names, as a key's own fingerprint before any subkey; the
    /// commit read at.
    async fn key_by_any(
        &self,
        candidates: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem>;
    /// The identity and its keys sorted by fingerprint; the commit read at.
    async fn identity(&self, id: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem>;
}

/// The online source: the relational index, caught up to the registry head before each answer.
pub struct IndexSource {
    index: Index,
    reader: Reader,
    catchup_timeout: Duration,
}

impl IndexSource {
    /// A source over `index`, kept at `reader`'s head within `catchup_timeout`
    /// (`SIGILLR_INDEX_CATCHUP_TIMEOUT`).
    pub fn new(index: Index, reader: Reader, catchup_timeout: Duration) -> IndexSource {
        IndexSource {
            index,
            reader,
            catchup_timeout,
        }
    }
}

#[tonic::async_trait]
impl LookupSource for IndexSource {
    /// Makes the index catch up to the registry head, within the catch-up timeout.
    async fn fresh(&self) -> Result<(), Problem> {
        let head = verified_head(&self.reader)?;
        if self.index.applied() == Some(head) {
            return Ok(());
        }
        match tokio::time::timeout(
            self.catchup_timeout,
            self.index.catch_up(&self.reader, head),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => Err(index_problem(&e)),
            Err(_) => Err(Problem::index_behind()),
        }
    }

    async fn key_by_any(
        &self,
        candidates: &[Fingerprint],
    ) -> Result<(Option<(KeyAnswer, KeyMatch)>, CommitId), Problem> {
        // DEF-027: every form, as key and as subkey, in one statement.
        self.index
            .key_by_any(candidates)
            .await
            .map_err(|e| index_problem(&e))
    }

    async fn identity(&self, id: &UserId) -> Result<(Option<IdentityAnswer>, CommitId), Problem> {
        self.index.identity(id).await.map_err(|e| index_problem(&e))
    }
}

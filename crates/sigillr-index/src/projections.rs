//! The list of projections. A full build and an incremental apply both go through here, so the
//! same code writes every row. A new projection module adds its two lines: `delete` in reverse
//! order, `insert` in forward order.

use sigillr_model::UserId;
use sigillr_store::IdentityDir;
use sqlx::postgres::PgConnection;

use crate::{IndexError, core};

/// Deletes every projection's rows for `ids`, last projection first.
pub(crate) async fn delete(tx: &mut PgConnection, ids: &[UserId]) -> Result<(), IndexError> {
    core::delete(tx, ids).await?;
    Ok(())
}

/// Inserts every projection's rows for `dirs`, first projection first.
pub(crate) async fn insert(tx: &mut PgConnection, dirs: &[IdentityDir]) -> Result<(), IndexError> {
    core::insert(tx, dirs).await?;
    Ok(())
}

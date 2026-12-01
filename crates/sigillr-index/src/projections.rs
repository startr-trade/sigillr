//! The list of projections. A full build and an incremental apply both go through here, so the
//! same code writes every row. A new projection module adds its two lines: `delete` in reverse
//! order, `insert` in forward order.

use sigillr_model::UserId;
use sigillr_pg::GenericClient;
use sigillr_store::IdentityDir;

use crate::{IndexError, core, directory, disable, key_alias, memberships, profile, recovery};

/// Deletes every projection's rows for `ids`, last projection first.
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    directory::delete(tx, ids).await?;
    memberships::delete(tx, ids).await?;
    disable::delete(tx, ids).await?;
    key_alias::delete(tx, ids).await?;
    profile::delete(tx, ids).await?;
    recovery::delete(tx, ids).await?;
    core::delete(tx, ids).await?;
    Ok(())
}

/// Inserts every projection's rows for `dirs`, first projection first.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    core::insert(tx, dirs).await?;
    recovery::insert(tx, dirs).await?;
    profile::insert(tx, dirs).await?;
    key_alias::insert(tx, dirs).await?;
    disable::insert(tx, dirs).await?;
    memberships::insert(tx, dirs).await?;
    directory::insert(tx, dirs).await?;
    Ok(())
}

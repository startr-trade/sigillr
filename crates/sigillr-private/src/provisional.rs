//! Provisional registrations and reserved names (FTR-022, migration `0700_provisional.sql`).
//!
//! A sign-up is held here, unpublished, until a later login or a second key publishes it, or
//! the purge deletes it after its lifetime. A row holds what the registration will publish and
//! nothing more: the names, the key as the key record will hold it, and the acknowledgement.
//! `reserved_names` keeps the SHA-256 of every name that was used while provisional and then
//! expired, so it is never given to someone else.
//!
//! [`ProvisionalStore::take`] deletes a row inside a transaction that outlives the call, on a
//! connection [`ProvisionalTake`] owns (as `Redemption` does): the caller commits it only after
//! the registry commit, and dropping it rolls the deletion back.

use std::str::FromStr;

use sigillr_model::{Fingerprint, Kind, UserId};
use sigillr_pg::{GenericClient, Object, Pool, Row};
use time::{Date, OffsetDateTime};

use crate::{PrivateError, col};

const COLUMNS: &str = "user_id, kind, pseudonym, tags, fingerprint, key, notice_version, \
     notice_sha256, created_at, confirmable_at, expires_at, used";

/// The advisory lock every insert runs under, so the count and the insert are one decision.
const INSERT_LOCK: &str = "provisional-insert";

/// A registration to hold.
#[derive(Debug, Clone, PartialEq)]
pub struct NewProvisional {
    /// The checked, stored form of the user_id.
    pub user_id: UserId,
    /// Person or organisation.
    pub kind: Kind,
    /// The pseudonym the person chose, if any.
    pub pseudonym: Option<String>,
    /// The checked tags.
    pub tags: Vec<String>,
    /// The key's fingerprint.
    pub fingerprint: Fingerprint,
    /// The key as the key record will hold it (SPKI PEM, algorithm, validity, issuer DN).
    pub key: serde_json::Value,
    /// The permanence notice version acknowledged at sign-up.
    pub notice_version: u32,
    /// Its text's SHA-256, hex.
    pub notice_sha256: String,
    /// When the sign-up was made.
    pub created_at: OffsetDateTime,
    /// From when a login publishes it.
    pub confirmable_at: OffsetDateTime,
    /// When the purge deletes it unless it was published.
    pub expires_at: OffsetDateTime,
}

/// A held registration.
#[derive(Debug, Clone, PartialEq)]
pub struct ProvisionalRow {
    /// The registration.
    pub row: NewProvisional,
    /// It signed in somewhere or answered a lookup; never a time.
    pub used: bool,
}

/// Why a registration is not held.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionalError {
    /// A held registration already has this user_id.
    #[error("the user_id is held by a provisional registration")]
    UserIdTaken,
    /// A held registration already has this key.
    #[error("the key is held by a provisional registration")]
    KeyHeld,
    /// As many registrations are held as the instance allows.
    #[error("the provisional registrations are full")]
    Full,
    /// The private store failed.
    #[error(transparent)]
    Db(#[from] PrivateError),
}

impl From<sigillr_pg::PoolError> for ProvisionalError {
    fn from(e: sigillr_pg::PoolError) -> Self {
        ProvisionalError::Db(e.into())
    }
}

impl From<tokio_postgres::Error> for ProvisionalError {
    fn from(e: tokio_postgres::Error) -> Self {
        ProvisionalError::Db(e.into())
    }
}

/// The provisional registrations and the reserved names.
pub struct ProvisionalStore<'a> {
    pool: &'a Pool,
}

fn row_from(r: &Row) -> Result<ProvisionalRow, PrivateError> {
    let user_id: String = col(r, "user_id")?;
    let kind: String = col(r, "kind")?;
    let fp: String = col(r, "fingerprint")?;
    let version: i32 = col(r, "notice_version")?;
    Ok(ProvisionalRow {
        row: NewProvisional {
            user_id: UserId::from_registry(&user_id)
                .map_err(|e| PrivateError::Corrupt(format!("user_id: {e}")))?,
            kind: serde_json::from_value(serde_json::Value::String(kind))
                .map_err(|e| PrivateError::Corrupt(format!("kind: {e}")))?,
            pseudonym: col(r, "pseudonym")?,
            tags: col(r, "tags")?,
            fingerprint: Fingerprint::from_str(&fp)
                .map_err(|e| PrivateError::Corrupt(format!("fingerprint: {e:?}")))?,
            key: col(r, "key")?,
            notice_version: u32::try_from(version)
                .map_err(|e| PrivateError::Corrupt(format!("notice_version: {e}")))?,
            notice_sha256: col(r, "notice_sha256")?,
            created_at: col(r, "created_at")?,
            confirmable_at: col(r, "confirmable_at")?,
            expires_at: col(r, "expires_at")?,
        },
        used: col(r, "used")?,
    })
}

fn kind_word(k: Kind) -> &'static str {
    match k {
        Kind::Person => "person",
        Kind::Organisation => "organisation",
    }
}

impl<'a> ProvisionalStore<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        ProvisionalStore { pool }
    }

    /// Holds `p`: `UserIdTaken` when a held row has its user_id, `KeyHeld` when one has its
    /// fingerprint, `Full` when `max` rows are held. The count and the insert run in one
    /// transaction under the advisory lock `provisional-insert`.
    pub async fn insert(&self, p: &NewProvisional, max: u32) -> Result<(), ProvisionalError> {
        let mut c = self.pool.get().await?;
        let tx = c.transaction().await?;
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext($1))",
            &[&INSERT_LOCK],
        )
        .await?;
        let taken: bool = col(
            &tx.query_one(
                "SELECT EXISTS (SELECT 1 FROM provisional_identities WHERE user_id = $1)",
                &[&p.user_id.as_str()],
            )
            .await?,
            0,
        )?;
        if taken {
            return Err(ProvisionalError::UserIdTaken);
        }
        let held: bool = col(
            &tx.query_one(
                "SELECT EXISTS (SELECT 1 FROM provisional_identities WHERE fingerprint = $1)",
                &[&p.fingerprint.to_string()],
            )
            .await?,
            0,
        )?;
        if held {
            return Err(ProvisionalError::KeyHeld);
        }
        let count: i64 = col(
            &tx.query_one("SELECT count(*) FROM provisional_identities", &[])
                .await?,
            0,
        )?;
        if count >= i64::from(max) {
            return Err(ProvisionalError::Full);
        }
        let version = i32::try_from(p.notice_version)
            .map_err(|e| PrivateError::Corrupt(format!("notice_version: {e}")))?;
        tx.execute(
            &format!(
                "INSERT INTO provisional_identities ({COLUMNS}) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, false)"
            ),
            &[
                &p.user_id.as_str(),
                &kind_word(p.kind),
                &p.pseudonym,
                &p.tags,
                &p.fingerprint.to_string(),
                &p.key,
                &version,
                &p.notice_sha256,
                &p.created_at,
                &p.confirmable_at,
                &p.expires_at,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The registration that holds the key `fp`.
    pub async fn by_fingerprint(
        &self,
        fp: &Fingerprint,
    ) -> Result<Option<ProvisionalRow>, PrivateError> {
        let c = self.pool.get().await?;
        let sql = format!("SELECT {COLUMNS} FROM provisional_identities WHERE fingerprint = $1");
        c.query_opt(sql.as_str(), &[&fp.to_string()])
            .await?
            .map(|r| row_from(&r))
            .transpose()
    }

    /// The registration that holds the user_id `id`.
    pub async fn by_user_id(&self, id: &UserId) -> Result<Option<ProvisionalRow>, PrivateError> {
        let c = self.pool.get().await?;
        let sql = format!("SELECT {COLUMNS} FROM provisional_identities WHERE user_id = $1");
        c.query_opt(sql.as_str(), &[&id.as_str()])
            .await?
            .map(|r| row_from(&r))
            .transpose()
    }

    /// Marks the registration used (signed in somewhere or answered a lookup); `true` when this
    /// call changed it. Once used, no later call writes.
    pub async fn mark_used(&self, user: &UserId) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "UPDATE provisional_identities SET used = true WHERE user_id = $1 AND NOT used",
            )
            .await?;
        Ok(c.execute(&st, &[&user.as_str()]).await? == 1)
    }

    /// Deletes `user`'s registration inside a transaction that the returned [`ProvisionalTake`]
    /// owns; `None` (nothing held) when there is none.
    pub async fn take(
        &self,
        user: &UserId,
    ) -> Result<Option<(ProvisionalRow, ProvisionalTake)>, PrivateError> {
        let mut t = ProvisionalTake {
            conn: Some(self.pool.get().await?),
        };
        t.conn().batch_execute("BEGIN").await?;
        let sql =
            format!("DELETE FROM provisional_identities WHERE user_id = $1 RETURNING {COLUMNS}");
        let row = t.conn().query_opt(sql.as_str(), &[&user.as_str()]).await?;
        match row {
            None => {
                t.finish("ROLLBACK").await?;
                Ok(None)
            }
            Some(r) => Ok(Some((row_from(&r)?, t))),
        }
    }

    /// The user_ids whose registration expired at or before `now`, oldest first, at most
    /// `limit`.
    pub async fn expired(
        &self,
        now: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<UserId>, PrivateError> {
        let c = self.pool.get().await?;
        let rows = c
            .query(
                "SELECT user_id FROM provisional_identities WHERE expires_at <= $1 \
                 ORDER BY expires_at, user_id LIMIT $2",
                &[&now, &i64::from(limit)],
            )
            .await?;
        rows.iter()
            .map(|r| {
                let s: String = col(r, 0)?;
                UserId::from_registry(&s).map_err(|e| PrivateError::Corrupt(format!("{e}")))
            })
            .collect()
    }

    /// Whether the name with this SHA-256 is reserved.
    pub async fn is_reserved(&self, sha256: [u8; 32]) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        col(
            &c.query_one(
                "SELECT EXISTS (SELECT 1 FROM reserved_names WHERE name_sha256 = $1)",
                &[&sha256.as_slice()],
            )
            .await?,
            0,
        )
    }

    /// How many names are reserved.
    pub async fn reserved_count(&self) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let n: i64 = col(
            &c.query_one("SELECT count(*) FROM reserved_names", &[])
                .await?,
            0,
        )?;
        Ok(u64::try_from(n).unwrap_or(0))
    }

    /// How many registrations are held.
    pub async fn held_count(&self) -> Result<u64, PrivateError> {
        let c = self.pool.get().await?;
        let n: i64 = col(
            &c.query_one("SELECT count(*) FROM provisional_identities", &[])
                .await?,
            0,
        )?;
        Ok(u64::try_from(n).unwrap_or(0))
    }
}

/// Reserves the name with this SHA-256 inside the caller's transaction; reserving it twice is
/// no error.
pub async fn reserve_in(
    tx: &impl GenericClient,
    sha256: [u8; 32],
    on: Date,
) -> Result<(), PrivateError> {
    tx.execute(
        "INSERT INTO reserved_names (name_sha256, reserved_on) VALUES ($1, $2) \
         ON CONFLICT (name_sha256) DO NOTHING",
        &[&sha256.as_slice(), &on],
    )
    .await?;
    Ok(())
}

/// A registration taken out of the store: the transaction that deleted it, on a connection of
/// its own. [`ProvisionalTake::commit`] ends it; dropped unfinished, the session ends and the
/// deletion is rolled back.
pub struct ProvisionalTake {
    conn: Option<Object>,
}

impl std::fmt::Debug for ProvisionalTake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProvisionalTake")
            .field("held", &self.conn.is_some())
            .finish()
    }
}

impl Drop for ProvisionalTake {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            drop(Object::take(conn));
        }
    }
}

impl ProvisionalTake {
    fn conn(&self) -> &Object {
        self.conn.as_ref().expect("held until the take ends")
    }

    /// The transaction's connection, for more statements in it (the purge deletes the user's
    /// other rows and reserves the name in the same transaction).
    pub fn client(&self) -> &Object {
        self.conn()
    }

    async fn finish(&mut self, sql: &str) -> Result<(), PrivateError> {
        let conn = self.conn.take().expect("held until the take ends");
        match conn.batch_execute(sql).await {
            Ok(()) => Ok(()),
            Err(e) => {
                drop(Object::take(conn));
                Err(e.into())
            }
        }
    }

    /// Commits the deletion.
    pub async fn commit(mut self) -> Result<(), PrivateError> {
        self.finish("COMMIT").await
    }

    /// Rolls the deletion back now.
    pub async fn rollback(mut self) -> Result<(), PrivateError> {
        self.finish("ROLLBACK").await
    }
}

//! `revocation_inputs`: what a CA revocation check needs when no certificate is presented (the
//! sweep, a refresh), written when a CA-issued key is bound (FEAT-017). The serial and the
//! responder URLs live only here, never in the registry (Q-4).

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pki::revocation::RevocationInputs;
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};

use crate::PrivateError;

const COLUMNS: &str =
    "fingerprint, user_id, serial, issuer_der, ocsp_urls, crl_urls, cert_not_after, created_at";

/// The `revocation_inputs` table.
#[derive(Debug, Clone, Copy)]
pub struct RevocationInputsTable<'a> {
    pool: &'a PgPool,
}

impl<'a> RevocationInputsTable<'a> {
    pub(crate) fn new(pool: &'a PgPool) -> Self {
        RevocationInputsTable { pool }
    }

    /// Records the inputs of a bound key. A row for the same fingerprint is replaced (a renewed
    /// certificate for the same key carries a new serial and URLs).
    pub async fn put(&self, row: &RevocationInputs) -> Result<(), PrivateError> {
        sqlx::query(
            "INSERT INTO revocation_inputs (fingerprint, user_id, serial, issuer_der, ocsp_urls, \
             crl_urls, cert_not_after, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (fingerprint) DO UPDATE SET user_id = EXCLUDED.user_id, \
             serial = EXCLUDED.serial, issuer_der = EXCLUDED.issuer_der, \
             ocsp_urls = EXCLUDED.ocsp_urls, crl_urls = EXCLUDED.crl_urls, \
             cert_not_after = EXCLUDED.cert_not_after, created_at = EXCLUDED.created_at",
        )
        .bind(row.fingerprint.to_string())
        .bind(row.user_id.as_str())
        .bind(&row.serial)
        .bind(&row.issuer_der)
        .bind(&row.ocsp_urls)
        .bind(&row.crl_urls)
        .bind(row.cert_not_after)
        .bind(row.created_at)
        .execute(self.pool)
        .await?;
        Ok(())
    }

    /// The inputs recorded for `fp`, if any.
    pub async fn get(&self, fp: &Fingerprint) -> Result<Option<RevocationInputs>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM revocation_inputs WHERE fingerprint = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(fp.to_string())
            .fetch_optional(self.pool)
            .await?;
        row.as_ref().map(inputs_from_row).transpose()
    }

    /// Deletes the inputs recorded for `fp` on behalf of `user`, if any (a recovery's new key
    /// that was cancelled or lapsed, FEAT-033). A row another identity has since stored for the
    /// same key is kept. Returns whether a row was deleted.
    pub async fn delete(&self, fp: &Fingerprint, user: &UserId) -> Result<bool, PrivateError> {
        let done =
            sqlx::query("DELETE FROM revocation_inputs WHERE fingerprint = $1 AND user_id = $2")
                .bind(fp.to_string())
                .bind(user.as_str())
                .execute(self.pool)
                .await?;
        Ok(done.rows_affected() > 0)
    }

    /// The inputs recorded for every fingerprint in `fps` that has a row, in fingerprint order
    /// (the sweep joins the index's active CA-issued keys with this).
    pub async fn get_many(
        &self,
        fps: &[Fingerprint],
    ) -> Result<Vec<RevocationInputs>, PrivateError> {
        let keys: Vec<String> = fps.iter().map(Fingerprint::to_string).collect();
        let sql = format!(
            "SELECT {COLUMNS} FROM revocation_inputs WHERE fingerprint = ANY($1) \
             ORDER BY fingerprint"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&keys)
            .fetch_all(self.pool)
            .await?;
        rows.iter().map(inputs_from_row).collect()
    }
}

fn inputs_from_row(row: &PgRow) -> Result<RevocationInputs, PrivateError> {
    let fp: String = row.try_get("fingerprint")?;
    let user: String = row.try_get("user_id")?;
    Ok(RevocationInputs {
        fingerprint: Fingerprint::from_str(&fp)
            .map_err(|e| PrivateError::Corrupt(format!("fingerprint {fp:?}: {e}")))?,
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        serial: row.try_get("serial")?,
        issuer_der: row.try_get("issuer_der")?,
        ocsp_urls: row.try_get("ocsp_urls")?,
        crl_urls: row.try_get("crl_urls")?,
        cert_not_after: row.try_get("cert_not_after")?,
        created_at: row.try_get("created_at")?,
    })
}

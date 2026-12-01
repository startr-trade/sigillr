//! `revocation_inputs`: what a CA revocation check needs when no certificate is presented (the
//! sweep, a refresh), written when a CA-issued key is bound (FEAT-017). The serial and the
//! responder URLs live only here, never in the registry (Q-4).

use std::str::FromStr;

use sigillr_model::{Fingerprint, UserId};
use sigillr_pg::{Pool, Row};
use sigillr_pki::revocation::RevocationInputs;

use crate::{PrivateError, col};

const COLUMNS: &str =
    "fingerprint, user_id, serial, issuer_der, ocsp_urls, crl_urls, cert_not_after, created_at";

/// The `revocation_inputs` table.
#[derive(Debug, Clone, Copy)]
pub struct RevocationInputsTable<'a> {
    pool: &'a Pool,
}

impl<'a> RevocationInputsTable<'a> {
    pub(crate) fn new(pool: &'a Pool) -> Self {
        RevocationInputsTable { pool }
    }

    /// Records the inputs of a bound key. A row for the same fingerprint is replaced (a renewed
    /// certificate for the same key carries a new serial and URLs).
    pub async fn put(&self, row: &RevocationInputs) -> Result<(), PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached(
                "INSERT INTO revocation_inputs (fingerprint, user_id, serial, issuer_der, \
                 ocsp_urls, crl_urls, cert_not_after, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (fingerprint) DO UPDATE SET user_id = EXCLUDED.user_id, \
                 serial = EXCLUDED.serial, issuer_der = EXCLUDED.issuer_der, \
                 ocsp_urls = EXCLUDED.ocsp_urls, crl_urls = EXCLUDED.crl_urls, \
                 cert_not_after = EXCLUDED.cert_not_after, created_at = EXCLUDED.created_at",
            )
            .await?;
        let fingerprint = row.fingerprint.to_string();
        c.execute(
            &st,
            &[
                &fingerprint,
                &row.user_id.as_str(),
                &row.serial,
                &row.issuer_der,
                &row.ocsp_urls,
                &row.crl_urls,
                &row.cert_not_after,
                &row.created_at,
            ],
        )
        .await?;
        Ok(())
    }

    /// The inputs recorded for `fp`, if any.
    pub async fn get(&self, fp: &Fingerprint) -> Result<Option<RevocationInputs>, PrivateError> {
        let sql = format!("SELECT {COLUMNS} FROM revocation_inputs WHERE fingerprint = $1");
        let c = self.pool.get().await?;
        let row = c.query_opt(sql.as_str(), &[&fp.to_string()]).await?;
        row.as_ref().map(inputs_from_row).transpose()
    }

    /// Deletes the inputs recorded for `fp` on behalf of `user`, if any (a recovery's new key
    /// that was cancelled or lapsed, FEAT-033). A row another identity has since stored for the
    /// same key is kept. Returns whether a row was deleted.
    pub async fn delete(&self, fp: &Fingerprint, user: &UserId) -> Result<bool, PrivateError> {
        let c = self.pool.get().await?;
        let st = c
            .prepare_cached("DELETE FROM revocation_inputs WHERE fingerprint = $1 AND user_id = $2")
            .await?;
        let done = c.execute(&st, &[&fp.to_string(), &user.as_str()]).await?;
        Ok(done > 0)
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
        let c = self.pool.get().await?;
        let rows = c.query(sql.as_str(), &[&keys]).await?;
        rows.iter().map(inputs_from_row).collect()
    }
}

fn inputs_from_row(row: &Row) -> Result<RevocationInputs, PrivateError> {
    let fp: String = col(row, "fingerprint")?;
    let user: String = col(row, "user_id")?;
    Ok(RevocationInputs {
        fingerprint: Fingerprint::from_str(&fp)
            .map_err(|e| PrivateError::Corrupt(format!("fingerprint {fp:?}: {e}")))?,
        user_id: UserId::from_registry(&user)
            .map_err(|e| PrivateError::Corrupt(format!("user_id {user:?}: {e}")))?,
        serial: col(row, "serial")?,
        issuer_der: col(row, "issuer_der")?,
        ocsp_urls: col(row, "ocsp_urls")?,
        crl_urls: col(row, "crl_urls")?,
        cert_not_after: col(row, "cert_not_after")?,
        created_at: col(row, "created_at")?,
    })
}

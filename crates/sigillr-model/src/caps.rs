//! FTR-032: the caps on every permanent record.
//!
//! The registry is a git repository whose history is never rewritten, so anything written stays
//! and every clone carries it. These constants bound each field and each count of one identity,
//! and the `check_*` functions test a record against them. The caps are checked when a record
//! is written (`sigillr_store::Edit`), never when one is read: a mirror follows what its
//! upstream committed.
//!
//! An error names the field, the cap and the amount found, never the value.

use std::fmt;

use crate::record::{IdentityRecord, Issuer, KeyRecord, Kind, OpKind, ParkedKey, ParkedRecord};

/// Tags in an identity.
pub const TAGS_MAX: usize = 32;
/// One tag, in bytes.
pub const TAG_BYTES_MAX: usize = 128;
/// A pseudonym, in bytes.
pub const PSEUDONYM_BYTES_MAX: usize = 256;
/// Members of an organisation.
pub const MEMBERS_MAX: usize = 2_000;
/// Admins of an organisation.
pub const ADMINS_MAX: usize = 200;
/// Key records per identity, revoked ones included (their files stay).
pub const KEYS_MAX: usize = 100;
/// OpenPGP subkeys of one key.
pub const SUBKEYS_MAX: usize = 16;
/// A public key's text, in bytes.
pub const PUBLIC_KEY_BYTES_MAX: usize = 16_384;
/// A key's algorithm name, in bytes.
pub const ALGORITHM_BYTES_MAX: usize = 32;
/// An issuer distinguished name, in bytes.
pub const ISSUER_DN_BYTES_MAX: usize = 1_024;
/// A revocation reason, in bytes.
pub const REVOCATION_REASON_BYTES_MAX: usize = 64;
/// Ops in a person's ledger.
pub const OPS_MAX_PERSON: usize = 2_000;
/// Ops in an organisation's ledger.
pub const OPS_MAX_ORGANISATION: usize = 20_000;
/// Closing ops are accepted up to the ops cap plus this.
pub const OPS_CLOSING_RESERVE: usize = 200;
/// A serialised op, in bytes.
pub const OP_FILE_BYTES_MAX: usize = 4_096;
/// A `member-remove-batch` op file may be this long (500 user_ids of 32 characters need about
/// 18 KB; FTR-034).
pub const OP_FILE_BYTES_MAX_BATCH: usize = 20_480;
/// The op kinds that may use [`OP_FILE_BYTES_MAX_BATCH`]; every other kind keeps
/// [`OP_FILE_BYTES_MAX`].
pub const BATCH_OP_KINDS: [&str; 1] = ["member-remove-batch"];
/// A serialised `identity.yaml`, in bytes.
pub const IDENTITY_FILE_BYTES_MAX: usize = 262_144;
/// A serialised key file, in bytes.
pub const KEY_FILE_BYTES_MAX: usize = 40_960;
/// Keys in a parked identity's tombstone.
pub const PARKED_KEYS_MAX: usize = KEYS_MAX;

/// The ops that must stay possible whatever an identity holds.
pub const CLOSING_OPS: [&str; 8] = [
    "revoke",
    "mark_compromised",
    "disable_requested",
    "disable_cancelled",
    "disable_effective",
    "retire",
    "recovery",
    "park",
];

/// Which cap a record broke: the field, the cap and what was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapError {
    /// The field, a literal such as `identity.tags`.
    pub field: &'static str,
    /// The cap.
    pub cap: usize,
    /// What the record held.
    pub found: usize,
}

impl CapError {
    fn unit(&self) -> &'static str {
        match self.field {
            "identity.tags" | "identity.members" | "identity.admins" | "identity.keys"
            | "key.subkeys" | "parked.keys" | "identity.ops" => "entries",
            _ => "bytes",
        }
    }
}

impl fmt::Display for CapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} holds {} {}; the cap is {}",
            self.field,
            self.found,
            self.unit(),
            self.cap
        )
    }
}

impl std::error::Error for CapError {}

/// The three whole-file byte caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `identity.yaml`.
    Identity,
    /// `keys/*.yaml`.
    Key,
    /// `ops/*.yaml`.
    Op,
}

fn over(field: &'static str, cap: usize, found: usize) -> Result<(), CapError> {
    if found > cap {
        Err(CapError { field, cap, found })
    } else {
        Ok(())
    }
}

/// Tags, tag bytes, pseudonym bytes, members and admins.
pub fn check_identity(r: &IdentityRecord) -> Result<(), CapError> {
    over("identity.tags", TAGS_MAX, r.tags.len())?;
    if let Some(longest) = r.tags.iter().map(String::len).max() {
        over("identity.tag_bytes", TAG_BYTES_MAX, longest)?;
    }
    if let Some(p) = &r.pseudonym {
        over(
            "identity.pseudonym_bytes",
            PSEUDONYM_BYTES_MAX,
            p.as_str().len(),
        )?;
    }
    over("identity.members", MEMBERS_MAX, r.members.len())?;
    over("identity.admins", ADMINS_MAX, r.admins.len())
}

fn check_key_fields(
    public_key: &str,
    algorithm: &str,
    issuer: &Issuer,
    reason: Option<&str>,
) -> Result<(), CapError> {
    over("key.public_key", PUBLIC_KEY_BYTES_MAX, public_key.len())?;
    over("key.algorithm", ALGORITHM_BYTES_MAX, algorithm.len())?;
    if let Issuer::Ca { dn } = issuer {
        over("key.issuer_dn", ISSUER_DN_BYTES_MAX, dn.len())?;
    }
    if let Some(reason) = reason {
        over(
            "key.revocation_reason",
            REVOCATION_REASON_BYTES_MAX,
            reason.len(),
        )?;
    }
    Ok(())
}

/// Public key, algorithm, issuer distinguished name, subkeys and revocation reason.
pub fn check_key(r: &KeyRecord) -> Result<(), CapError> {
    over("key.subkeys", SUBKEYS_MAX, r.subkeys.len())?;
    check_key_fields(
        &r.public_key,
        &r.algorithm,
        &r.issuer,
        r.revoked.as_ref().map(|v| v.reason.as_str()),
    )
}

fn check_parked_key(k: &ParkedKey) -> Result<(), CapError> {
    check_key_fields(
        &k.public_key,
        &k.algorithm,
        &k.issuer,
        k.revoked.as_ref().map(|v| v.reason.as_str()),
    )
}

/// The tombstone's key count, then each key's fields as in [`check_key`].
pub fn check_parked(r: &ParkedRecord) -> Result<(), CapError> {
    over("parked.keys", PARKED_KEYS_MAX, r.keys.len())?;
    r.keys.iter().try_for_each(check_parked_key)
}

/// The whole-file byte cap of `kind`.
pub fn check_file(kind: FileKind, bytes: &[u8]) -> Result<(), CapError> {
    let (field, cap) = match kind {
        FileKind::Identity => ("identity.file", IDENTITY_FILE_BYTES_MAX),
        FileKind::Key => ("key.file", KEY_FILE_BYTES_MAX),
        FileKind::Op => ("op.file", OP_FILE_BYTES_MAX),
    };
    over(field, cap, bytes.len())
}

/// The whole-file cap of an op of `kind`: [`OP_FILE_BYTES_MAX_BATCH`] for the kinds in
/// [`BATCH_OP_KINDS`], [`OP_FILE_BYTES_MAX`] for every other.
pub fn check_op_file(kind: &str, bytes: &[u8]) -> Result<(), CapError> {
    if BATCH_OP_KINDS.contains(&kind) {
        over("op.file", OP_FILE_BYTES_MAX_BATCH, bytes.len())
    } else {
        check_file(FileKind::Op, bytes)
    }
}

/// The most ops a ledger of `kind` holds before only closing ops are accepted.
pub const fn ops_cap(kind: Kind) -> usize {
    match kind {
        Kind::Person => OPS_MAX_PERSON,
        Kind::Organisation => OPS_MAX_ORGANISATION,
    }
}

/// Whether `op` is a closing op, accepted past the ops cap up to [`OPS_CLOSING_RESERVE`] more.
pub fn is_closing(op: &OpKind) -> bool {
    CLOSING_OPS.contains(&op.as_str())
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;
    use crate::{By, Fingerprint, Mapping, OpRecord, OpSeq, UserId, Value, to_yaml};

    /// FTR-034 R-11, R-13: 500 user_ids of the longest length serialise within the batch cap;
    /// every other kind keeps the ordinary cap.
    #[test]
    fn batch_op_of_500_longest_ids_fits_the_batch_cap() {
        let ids: Vec<String> = (0..500).map(|i| format!("{i:0>32}")).collect();
        let mut detail = Mapping::new();
        detail.insert(
            "members",
            Value::Seq(ids.iter().map(|s| Value::from(s.as_str())).collect()),
        );
        detail.insert("count", 500_u64);
        detail.insert("acting", "a".repeat(32).as_str());
        let op = OpRecord {
            seq: OpSeq::new(19_999),
            op: OpKind::new_static("member-remove-batch"),
            at: datetime!(2026-12-03 10:00:00 UTC),
            user_id: UserId::from_registry(&"o".repeat(32)).expect("user_id"),
            by: By::User,
            key: Some(Fingerprint::of_spki(b"admin")),
            detail,
            prev: Some([7; 32]),
        };
        let bytes = to_yaml(&op);
        assert!(bytes.len() > OP_FILE_BYTES_MAX, "{} bytes", bytes.len());
        assert!(
            bytes.len() <= OP_FILE_BYTES_MAX_BATCH,
            "{} bytes",
            bytes.len()
        );
        assert!(check_op_file("member-remove-batch", &bytes).is_ok());
        for other in ["member-remove", "member-add", "member-leave", "bind"] {
            let e = check_op_file(other, &bytes).expect_err("ordinary cap");
            assert_eq!(e.cap, OP_FILE_BYTES_MAX);
        }
        assert!(check_op_file("member-remove", &bytes[..OP_FILE_BYTES_MAX]).is_ok());
    }
}

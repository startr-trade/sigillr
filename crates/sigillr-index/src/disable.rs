//! The disable operations (FEAT-036) and the `pending_disable` projection.
//!
//! Three op kinds: `disable_requested` (by the user, with the login key, `detail`
//! `effective_at` and `notice`), `disable_cancelled` (by the user, `detail` `via`) and
//! `disable_effective` (by the service, `detail` `revoked_keys`). They are declared here because
//! the index folds them and cannot depend on the account crate, which re-exports them.

use sigillr_model::format::{Mapping, Value, parse_rfc3339, rfc3339};
use sigillr_model::{Fingerprint, OpKind, OpRecord};
use time::OffsetDateTime;

/// A disable was asked for; the identity is `disabling` until `effective_at`.
pub const DISABLE_REQUESTED: OpKind = OpKind::new_static("disable_requested");
/// A pending disable was cancelled; the identity is `active` again.
pub const DISABLE_CANCELLED: OpKind = OpKind::new_static("disable_cancelled");
/// The disable took effect: every key revoked, the identity `disabled`.
pub const DISABLE_EFFECTIVE: OpKind = OpKind::new_static("disable_effective");

/// The `detail` of a `disable_requested` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableRequested {
    /// When the disable takes effect: the request's time plus the waiting window.
    pub effective_at: OffsetDateTime,
    /// The version of the permanence notice acknowledged.
    pub notice: u32,
}

impl DisableRequested {
    /// The op's `detail` mapping.
    pub fn to_detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert(
            "effective_at",
            rfc3339(self.effective_at).unwrap_or_default(),
        );
        m.insert("notice", self.notice);
        m
    }

    /// Reads a `detail` mapping; `None` when a field is missing or malformed.
    pub fn from_detail(d: &Mapping) -> Option<DisableRequested> {
        Some(DisableRequested {
            effective_at: parse_rfc3339(text(d, "effective_at")?).ok()?,
            notice: u32::try_from(d.get("notice")?.as_u64()?).ok()?,
        })
    }
}

/// The `detail` of a `disable_cancelled` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableCancelled {
    /// How the owner proved it: `bound_key`, `totp` or `recovery_code`.
    pub via: String,
}

impl DisableCancelled {
    /// The op's `detail` mapping.
    pub fn to_detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert("via", self.via.clone());
        m
    }

    /// Reads a `detail` mapping; `None` when `via` is missing.
    pub fn from_detail(d: &Mapping) -> Option<DisableCancelled> {
        Some(DisableCancelled {
            via: text(d, "via")?.to_owned(),
        })
    }
}

/// The `detail` of a `disable_effective` op.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisableEffective {
    /// The keys this op revoked, by fingerprint.
    pub revoked_keys: Vec<Fingerprint>,
}

impl DisableEffective {
    /// The op's `detail` mapping.
    pub fn to_detail(&self) -> Mapping {
        let mut m = Mapping::new();
        m.insert(
            "revoked_keys",
            Value::Seq(
                self.revoked_keys
                    .iter()
                    .map(|f| Value::String(f.to_string()))
                    .collect(),
            ),
        );
        m
    }

    /// Reads a `detail` mapping; `None` when `revoked_keys` is missing or holds a value that is
    /// not a fingerprint.
    pub fn from_detail(d: &Mapping) -> Option<DisableEffective> {
        let Some(Value::Seq(items)) = d.get("revoked_keys") else {
            return None;
        };
        let revoked_keys = items
            .iter()
            .map(|v| v.as_str().and_then(|s| s.parse().ok()))
            .collect::<Option<Vec<_>>>()?;
        Some(DisableEffective { revoked_keys })
    }
}

fn text<'a>(d: &'a Mapping, k: &str) -> Option<&'a str> {
    d.get(k).and_then(Value::as_str)
}

/// The last `disable_requested` op of `ops`.
pub fn last_request(ops: &[OpRecord]) -> Option<&OpRecord> {
    ops.iter().rev().find(|o| o.op == DISABLE_REQUESTED)
}

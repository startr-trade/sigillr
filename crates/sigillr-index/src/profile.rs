//! The profile operations (FEAT-039) and their projection: `profile_edit` records which parts
//! of the public profile changed (`detail.fields`, a list of `pseudonym` and `tags`; the new
//! values are in `identity.yaml`), `retire` records the profile's tombstone (empty detail). The
//! profile state is derived from the ops: the `at` of the first `retire` op is when the profile
//! was retired, and nothing after it clears it. The projection fills
//! `identities.profile_retired_at`.

use sigillr_model::format::{Mapping, Value};
use sigillr_model::{OpKind, OpRecord, UserId};
use sigillr_pg::GenericClient;
use sigillr_store::IdentityDir;
use time::OffsetDateTime;

use crate::IndexError;

/// The op kind of a profile edit.
pub const PROFILE_EDIT: OpKind = OpKind::new_static("profile_edit");

/// The op kind of a profile's retirement.
pub const RETIRE: OpKind = OpKind::new_static("retire");

/// When the profile was retired: the `at` of the first `retire` op, `None` while it is active.
pub fn retired_at(ops: &[OpRecord]) -> Option<OffsetDateTime> {
    ops.iter().find(|o| o.op == RETIRE).map(|o| o.at)
}

/// The `detail` of a `profile_edit` op: `fields`, the names of the parts that changed
/// (`pseudonym`, `tags`), in the order given.
pub fn edit_detail(fields: &[&str]) -> Mapping {
    let mut m = Mapping::new();
    m.insert(
        "fields",
        Value::Seq(fields.iter().map(|f| Value::from(*f)).collect()),
    );
    m
}

/// The changed parts a `profile_edit` op's `detail` names; empty when it names none.
pub fn edited_fields(detail: &Mapping) -> Vec<String> {
    match detail.get("fields") {
        Some(Value::Seq(v)) => v
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    }
}

/// Clears `profile_retired_at` of `ids` (their rows are deleted next by the core projection).
pub(crate) async fn delete(tx: &impl GenericClient, ids: &[UserId]) -> Result<(), IndexError> {
    if ids.is_empty() {
        return Ok(());
    }
    let ids: Vec<&str> = ids.iter().map(UserId::as_str).collect();
    let st = tx
        .prepare_cached(
            "UPDATE identities SET profile_retired_at = NULL WHERE user_id = ANY($1::text[])",
        )
        .await?;
    tx.execute(&st, &[&ids]).await?;
    Ok(())
}

/// Sets `profile_retired_at` for each of `dirs` whose profile is retired.
pub(crate) async fn insert(
    tx: &impl GenericClient,
    dirs: &[IdentityDir],
) -> Result<(), IndexError> {
    let mut users = Vec::new();
    let mut values = Vec::new();
    for d in dirs {
        if let Some(at) = retired_at(&d.ops) {
            users.push(d.identity.user_id.as_str().to_owned());
            values.push(at);
        }
    }
    if users.is_empty() {
        return Ok(());
    }
    let st = tx
        .prepare_cached(
            "UPDATE identities i SET profile_retired_at = x.r \
             FROM UNNEST($1::text[], $2::timestamptz[]) AS x(u, r) WHERE i.user_id = x.u",
        )
        .await?;
    tx.execute(&st, &[&users, &values]).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use sigillr_model::format::{from_yaml, to_yaml};
    use sigillr_model::{By, OpSeq, UserId};

    use super::*;

    fn op(seq: u32, kind: OpKind, at: i64, detail: Mapping) -> OpRecord {
        OpRecord {
            seq: OpSeq::new(seq),
            op: kind,
            at: OffsetDateTime::from_unix_timestamp(at).unwrap(),
            user_id: UserId::from_registry("alice").unwrap(),
            by: By::User,
            key: None,
            detail,
            prev: None,
        }
    }

    #[test]
    fn profile_op_yaml_roundtrip() {
        let edit = op(
            1,
            PROFILE_EDIT,
            1_700_000_000,
            edit_detail(&["pseudonym", "tags"]),
        );
        let back: OpRecord = from_yaml(&to_yaml(&edit)).unwrap();
        assert_eq!(back.op, PROFILE_EDIT);
        assert_eq!(edited_fields(&back.detail), ["pseudonym", "tags"]);

        let retire = op(2, RETIRE, 1_700_000_100, Mapping::new());
        let back: OpRecord = from_yaml(&to_yaml(&retire)).unwrap();
        assert_eq!(back.op, RETIRE);
        assert!(edited_fields(&back.detail).is_empty());
        assert_eq!(retired_at(&[back]), Some(retire.at));
    }

    #[test]
    fn retired_stays_retired_from_the_first_retire() {
        let first = op(2, RETIRE, 200, Mapping::new());
        let ops = [
            op(1, PROFILE_EDIT, 100, edit_detail(&["tags"])),
            first.clone(),
            op(3, PROFILE_EDIT, 300, edit_detail(&["tags"])),
            op(4, RETIRE, 400, Mapping::new()),
        ];
        assert_eq!(retired_at(&ops[..1]), None);
        assert_eq!(retired_at(&ops), Some(first.at));
    }
}

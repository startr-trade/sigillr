//! The one verification of a restore notice (DEF-008): a signed commit, the first after a
//! restored head `T`, that adds `.sigillr/restores/<seq:06>.yaml` and its `.sig` and nothing
//! else. Copies and `registry verify` read it to tell a deliberate restore from a rollback.

use gix::ObjectId;
use sigillr_model::{CommitId, RestoreNotice, from_yaml};

use crate::error::StoreError;
use crate::layout;
use crate::reader::{Reader, Snapshot};
use crate::registry::restore_count;
use crate::sign::OP_NAMESPACE;

/// The trailer a restore notice commit carries.
const RESTORE_TRAILER: &str = "Sigillr-Op: restore";

fn bad(commit: CommitId, reason: impl Into<String>) -> StoreError {
    StoreError::BadRestoreNotice {
        commit,
        reason: reason.into(),
    }
}

/// The (name, id) entries of the tree at `path` in `snap`; empty if absent.
fn entries(snap: &Snapshot, path: &str) -> Result<Vec<(String, ObjectId)>, StoreError> {
    snap.list(snap.subtree(path)?)
}

/// Whether `commit` is a valid restore notice, read through `reader` (checked reads, DEF-007).
///
/// `Ok(None)` when the commit neither carries `Sigillr-Op: restore` in its message nor changes
/// anything under `.sigillr/restores`. `Err(BadRestoreNotice)` when it does either one and any
/// of these checks fails, in order:
/// 1. it has exactly one parent, P;
/// 2. against P's tree, it adds exactly two paths, `restore_file(seq)` and
///    `restore_sig_file(seq)`, with seq = P's count of `.sigillr/restores/*.yaml` + 1; every other
///    root entry and every other `.sigillr` entry has the same id as in P;
/// 3. the file parses as [`RestoreNotice`] (format `sigillr.restore/v1`), with matching `seq`,
///    `to == P`, `from != to`, and `origin` equal to P's `.sigillr/format` origin;
/// 4. the `.sig` verifies over the file's exact bytes with a trusted key in namespace
///    `sigillr-op`.
///
/// The commit's own signature is `verify_chain`'s job; callers have already run it.
pub fn restore_notice(
    reader: &Reader,
    commit: CommitId,
) -> Result<Option<RestoreNotice>, StoreError> {
    let (_, parents, message) = reader.commit_parts(commit)?;
    let claims_by_message = String::from_utf8_lossy(&message)
        .lines()
        .any(|l| l.trim_end() == RESTORE_TRAILER);
    let snap = reader.snapshot(commit)?;
    let mine = snap.subtree(layout::RESTORES)?;
    let parent_snap = match parents.first() {
        Some(p) => Some(reader.snapshot(CommitId::new(*p))?),
        None => None,
    };
    let theirs = match &parent_snap {
        Some(ps) => ps.subtree(layout::RESTORES)?,
        None => None,
    };
    if !claims_by_message && mine == theirs {
        return Ok(None);
    }

    // 1. exactly one parent
    let (parent, ps) = match (parents.as_slice(), parent_snap) {
        ([p], Some(ps)) => (CommitId::new(*p), ps),
        _ => {
            return Err(bad(
                commit,
                format!("it has {} parents, not one", parents.len()),
            ));
        }
    };

    // 2. it adds its two files and changes nothing else
    let seq = restore_count(&ps)?.saturating_add(1);
    let file = layout::restore_file(seq);
    let sig_file = layout::restore_sig_file(seq);
    let more = || bad(commit, "it changes more than its notice");
    let root_new = entries(&snap, "")?;
    let root_old = entries(&ps, "")?;
    if !same_except(&root_new, &root_old, ".sigillr") {
        return Err(more());
    }
    if !same_except(
        &entries(&snap, ".sigillr")?,
        &entries(&ps, ".sigillr")?,
        "restores",
    ) {
        return Err(more());
    }
    let new_restores = entries(&snap, layout::RESTORES)?;
    let old_restores = entries(&ps, layout::RESTORES)?;
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_owned();
    let (file_name, sig_name) = (base(&file), base(&sig_file));
    let mut added: Vec<&str> = Vec::new();
    for (name, id) in &new_restores {
        match old_restores.iter().find(|(n, _)| n == name) {
            Some((_, old_id)) if old_id == id => {}
            Some(_) => return Err(more()),
            None => added.push(name.as_str()),
        }
    }
    if old_restores
        .iter()
        .any(|(n, _)| !new_restores.iter().any(|(m, _)| m == n))
    {
        return Err(more());
    }
    added.sort_unstable();
    let mut want = vec![file_name.as_str(), sig_name.as_str()];
    want.sort_unstable();
    if added != want {
        return Err(bad(
            commit,
            format!("it does not add exactly {file} and {sig_file}"),
        ));
    }

    // 3. the notice itself
    let bytes = snap
        .read(&file)?
        .ok_or_else(|| bad(commit, format!("{file} is missing")))?;
    let notice: RestoreNotice =
        from_yaml(&bytes).map_err(|e| bad(commit, format!("{file} does not parse: {e}")))?;
    if notice.seq != seq {
        return Err(bad(commit, format!("its seq is {}, not {seq}", notice.seq)));
    }
    if notice.to != parent {
        return Err(bad(
            commit,
            format!("it restores to {}, not to its parent {parent}", notice.to),
        ));
    }
    if notice.from == notice.to {
        return Err(bad(commit, "it restores from the head it restores to"));
    }
    let origin = ps.origin()?;
    if notice.origin != origin {
        return Err(bad(
            commit,
            format!("its origin is {}, not {origin}", notice.origin),
        ));
    }

    // 4. the notice's own signature
    let sig = snap
        .read(&sig_file)?
        .ok_or_else(|| bad(commit, format!("{sig_file} is missing")))?;
    if reader.trusted().verify(OP_NAMESPACE, &bytes, &sig).is_err() {
        return Err(bad(
            commit,
            "its notice signature does not verify with a trusted key",
        ));
    }
    Ok(Some(notice))
}

/// Every restore notice on the first-parent chain ending at `head`, oldest first (`registry
/// verify`): each commit whose `.sigillr/restores` tree differs from its parent's must be a
/// valid notice ([`restore_notice`]), else `Err(BadRestoreNotice)`.
pub fn restore_notices(
    reader: &Reader,
    head: CommitId,
) -> Result<Vec<(CommitId, RestoreNotice)>, StoreError> {
    let mut out = Vec::new();
    let mut next = Some(head);
    while let Some(c) = next {
        let (_, parents, _) = reader.commit_parts(c)?;
        let parent = parents.first().map(|p| CommitId::new(*p));
        let mine = reader.snapshot(c)?.subtree(layout::RESTORES)?;
        let theirs = match parent {
            Some(p) => reader.snapshot(p)?.subtree(layout::RESTORES)?,
            None => None,
        };
        if mine != theirs {
            match restore_notice(reader, c)? {
                Some(n) => out.push((c, n)),
                None => return Err(bad(c, "it changes the restore notices")),
            }
        }
        next = parent;
    }
    out.reverse();
    Ok(out)
}

/// Whether `a` and `b` hold the same entries with the same ids, apart from `except`.
fn same_except(a: &[(String, ObjectId)], b: &[(String, ObjectId)], except: &str) -> bool {
    let strip = |v: &[(String, ObjectId)]| -> Vec<(String, ObjectId)> {
        v.iter().filter(|(n, _)| n != except).cloned().collect()
    };
    strip(a) == strip(b)
}

#[cfg(test)]
mod tests {
    use sigillr_model::to_yaml;
    use time::OffsetDateTime;

    use super::*;
    use crate::registry::Registry;
    use crate::registry::tests::{add, fresh};
    use crate::sign::Signer;

    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_795_000_100).expect("time")
    }

    fn notice(seq: u32, from: CommitId, to: CommitId) -> RestoreNotice {
        RestoreNotice {
            seq,
            at: at(),
            origin: "https://sigillr.test".into(),
            from,
            to,
        }
    }

    /// The notice file and its `.sig` by `signer`, for `seq`.
    fn files(n: &RestoreNotice, signer: &Signer) -> Vec<(String, Vec<u8>)> {
        let bytes = to_yaml(n);
        let sig = signer.op(&bytes).expect("sign");
        vec![
            (layout::restore_file(n.seq), bytes),
            (layout::restore_sig_file(n.seq), sig),
        ]
    }

    fn forge(reg: &Registry, staged: &[(String, Vec<u8>)]) -> CommitId {
        reg.forge_commit(
            staged,
            "restore registry\n\nSigillr-Op: restore\n".into(),
            at(),
        )
        .expect("forged commit")
    }

    fn reason(r: Result<Option<RestoreNotice>, StoreError>) -> String {
        match r {
            Err(StoreError::BadRestoreNotice { reason, .. }) => reason,
            other => panic!("expected BadRestoreNotice, got {other:?}"),
        }
    }

    #[test]
    fn notice_valid() {
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let n = reg.write_restore_notice(c1, at()).expect("notice").commit;
        assert_eq!(
            restore_notice(reg.reader(), n).expect("checked"),
            Some(notice(1, c1, c2))
        );
        // a second restore is seq 2
        let n2 = reg.write_restore_notice(c2, at()).expect("notice").commit;
        assert_eq!(
            restore_notice(reg.reader(), n2).expect("checked"),
            Some(notice(2, c2, n))
        );
    }

    #[test]
    fn notice_refuses_extra_change() {
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let mut staged = files(&notice(1, c1, c2), reg.signer_for_tests());
        staged.push((layout::README.to_owned(), b"changed\n".to_vec()));
        let n = forge(&reg, &staged);
        assert!(reason(restore_notice(reg.reader(), n)).contains("changes more than its notice"));
        // a change elsewhere under .sigillr too
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let mut staged = files(&notice(1, c1, c2), reg.signer_for_tests());
        staged.push((".sigillr/extra".to_owned(), b"x\n".to_vec()));
        let n = forge(&reg, &staged);
        assert!(reason(restore_notice(reg.reader(), n)).contains("changes more than its notice"));
    }

    #[test]
    fn notice_refuses_wrong_to() {
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let _c2 = add(&reg, "bob-2").expect("bob").commit;
        let root = reg.reader().root(c1).expect("root");
        let n = forge(&reg, &files(&notice(1, root, c1), reg.signer_for_tests()));
        assert!(reason(restore_notice(reg.reader(), n)).contains("not to its parent"));
    }

    #[test]
    fn notice_refuses_untrusted_sig() {
        let (dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let other_key = dir.path().join("other-key");
        sigillr_testkit::write_ed25519_key(&other_key);
        let other = Signer::load(&other_key).expect("other signer");
        let n = forge(&reg, &files(&notice(1, c1, c2), &other));
        assert!(reason(restore_notice(reg.reader(), n)).contains("signature"));
    }

    #[test]
    fn notice_refuses_seq_gap() {
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let n = forge(&reg, &files(&notice(2, c1, c2), reg.signer_for_tests()));
        assert!(reason(restore_notice(reg.reader(), n)).contains("does not add exactly"));
        // a file numbered 1 that says seq 2
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let c2 = add(&reg, "bob-2").expect("bob").commit;
        let mut staged = files(&notice(2, c1, c2), reg.signer_for_tests());
        staged[0].0 = layout::restore_file(1);
        staged[1].0 = layout::restore_sig_file(1);
        let n = forge(&reg, &staged);
        assert!(reason(restore_notice(reg.reader(), n)).contains("its seq is 2"));
    }

    #[test]
    fn not_a_notice_is_none() {
        let (_dir, _cfg, reg) = fresh();
        let c1 = add(&reg, "alice-1").expect("alice").commit;
        let root = reg.reader().root(c1).expect("root");
        assert_eq!(restore_notice(reg.reader(), c1).expect("checked"), None);
        assert_eq!(restore_notice(reg.reader(), root).expect("checked"), None);
        // a commit that only says it is a restore is checked, and refused
        let n = forge(&reg, &[(layout::README.to_owned(), b"changed\n".to_vec())]);
        assert!(matches!(
            restore_notice(reg.reader(), n),
            Err(StoreError::BadRestoreNotice { .. })
        ));
    }
}

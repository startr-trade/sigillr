//! Helpers that alter a registry's object files the way someone with write access to the volume
//! would (DEF-007): overwrite the loose file of an object with the zlib bytes of other content.
//! They read with plain gix on purpose; they are test helpers, not product code.

use std::path::{Path, PathBuf};

pub use gix::ObjectId;
pub use gix::object::Kind;
use sigillr_model::CommitId;

/// The path of `id`'s loose file in the bare repository at `repo`.
pub fn loose_path(repo: &Path, id: &ObjectId) -> PathBuf {
    let hex = id.to_hex().to_string();
    repo.join("objects").join(&hex[..2]).join(&hex[2..])
}

/// The zlib bytes of `id`'s loose file. Panics if `id` is not loose in `repo`.
pub fn loose_bytes(repo: &Path, id: &ObjectId) -> Vec<u8> {
    let path = loose_path(repo, id);
    std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "object {id} is not loose in {} ({}): {e}",
            repo.display(),
            path.display()
        )
    })
}

/// The id and loose zlib bytes of an object of `kind` with `data`, written into a scratch bare
/// repository.
pub fn compress(kind: Kind, data: &[u8]) -> (ObjectId, Vec<u8>) {
    use gix::objs::Write as _;
    let dir = tempfile::tempdir().expect("tempdir");
    let repo = gix::init_bare(dir.path()).expect("init a scratch repository");
    let id = repo
        .objects
        .write_buf(kind, data)
        .expect("write the object");
    (id, loose_bytes(dir.path(), &id))
}

/// Overwrites `id`'s loose file in `repo` with `zlib`, making the file writable first (loose
/// files are written read-only).
pub fn overwrite(repo: &Path, id: &ObjectId, zlib: &[u8]) {
    let path = loose_path(repo, id);
    let meta = std::fs::metadata(&path)
        .unwrap_or_else(|e| panic!("object {id} is not loose in {}: {e}", repo.display()));
    let mut perms = meta.permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(&path, perms).expect("make the object file writable");
    std::fs::write(&path, zlib).expect("overwrite the object file");
}

/// Overwrites `target`'s loose file with `with`'s loose file. Panics, saying so, if either
/// object is not loose.
pub fn substitute(repo: &Path, target: &ObjectId, with: &ObjectId) {
    assert!(
        loose_path(repo, target).is_file(),
        "substitute: target {target} is not a loose object in {}",
        repo.display()
    );
    assert!(
        loose_path(repo, with).is_file(),
        "substitute: replacement {with} is not a loose object in {}",
        repo.display()
    );
    let bytes = loose_bytes(repo, with);
    overwrite(repo, target, &bytes);
}

/// The id of the entry at `path` (a blob or a tree) in `commit`'s tree. Panics if absent.
pub fn blob_at(repo: &Path, commit: CommitId, path: &str) -> ObjectId {
    let r = gix::open_opts(repo, gix::open::Options::isolated()).expect("open the repository");
    let tree = r
        .find_commit(commit.object_id())
        .expect("the commit")
        .tree()
        .expect("its tree");
    tree.lookup_entry_by_path(path)
        .expect("a tree lookup")
        .unwrap_or_else(|| panic!("nothing at `{path}` in {commit}"))
        .object_id()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn substitute_swaps_loose_file() {
        use gix::objs::Write as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = gix::init_bare(dir.path()).expect("init");
        let a = repo.objects.write_buf(Kind::Blob, b"a\n").expect("a");
        let b = repo.objects.write_buf(Kind::Blob, b"b\n").expect("b");
        substitute(dir.path(), &a, &b);
        assert_eq!(loose_bytes(dir.path(), &a), loose_bytes(dir.path(), &b));
        // gix reads the substituted bytes under the old name, unchecked
        let r = gix::open_opts(dir.path(), gix::open::Options::isolated()).expect("open");
        assert_eq!(r.find_object(a).expect("read").data, b"b\n");
        let (id, z) = compress(Kind::Blob, b"c\n");
        overwrite(dir.path(), &a, &z);
        assert_eq!(loose_bytes(dir.path(), &a), z);
        assert_ne!(id, a);
    }
}

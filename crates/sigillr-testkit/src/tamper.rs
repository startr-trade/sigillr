//! Helpers that alter a registry's object files the way someone with write access to the volume
//! would (DEF-007): overwrite the loose file of an object with the zlib bytes of other content,
//! or move the registry's head back to an older commit (DEF-008). They read with plain gix on
//! purpose; they are test helpers, not product code.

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

/// Points the registry at `repo` back (or anywhere) at `to`, the way a writer of the volume
/// would: writes `refs/heads/main` as a loose ref, which takes precedence over `packed-refs`,
/// and the `sigillr-verified` marker, each as `<hex>\n`. Every object stays genuine.
pub fn rewind_main(repo: &Path, to: CommitId) {
    let line = format!("{to}\n");
    let main = sigillr_store::MAIN
        .split('/')
        .fold(repo.to_path_buf(), |p, part| p.join(part));
    if let Some(dir) = main.parent() {
        std::fs::create_dir_all(dir).expect("create the refs directory");
    }
    std::fs::write(&main, &line).expect("write refs/heads/main");
    std::fs::write(repo.join(sigillr_store::VERIFIED_MARKER), &line).expect("write the marker");
}

/// Copies the registry volume at `from` to `to` (a backup taken at the current head), file by
/// file, skipping the writer's lock file. `to` is created; it must not exist or be empty.
pub fn copy_registry(from: &Path, to: &Path) {
    fn walk(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("create the copy's directory");
        for entry in std::fs::read_dir(from).expect("read the registry directory") {
            let entry = entry.expect("a directory entry");
            let name = entry.file_name();
            if name == sigillr_store::LOCK_FILE {
                continue;
            }
            let ty = entry.file_type().expect("the entry's type");
            let target = to.join(&name);
            if ty.is_dir() {
                walk(&entry.path(), &target);
            } else if ty.is_file() {
                std::fs::copy(entry.path(), &target).expect("copy a registry file");
            }
        }
    }
    walk(from, to);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool::{TOOL_TIMEOUT, run_tool};

    /// A commit object over the empty tree, written raw (no signature: gix is not the store).
    fn raw_commit(repo: &gix::Repository, parent: Option<ObjectId>, msg: &str) -> ObjectId {
        use gix::objs::Write as _;
        let tree = repo.objects.write_buf(Kind::Tree, b"").expect("tree");
        let mut body = format!("tree {tree}\n");
        if let Some(p) = parent {
            body.push_str(&format!("parent {p}\n"));
        }
        body.push_str("author t <t> 0 +0000\ncommitter t <t> 0 +0000\n\n");
        body.push_str(msg);
        repo.objects
            .write_buf(Kind::Commit, body.as_bytes())
            .expect("commit")
    }

    fn resolve_main(path: &Path) -> ObjectId {
        let r = gix::open_opts(path, gix::open::Options::isolated()).expect("open");
        r.find_reference(sigillr_store::MAIN)
            .expect("main")
            .into_fully_peeled_id()
            .expect("peeled")
            .detach()
    }

    #[test]
    fn rewind_main_moves_head_over_packed_refs() {
        if run_tool(
            std::process::Command::new("git").arg("--version"),
            TOOL_TIMEOUT,
        )
        .is_err()
        {
            println!("skipped: `git` is not on PATH, so the ref cannot be packed");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = gix::init_bare(dir.path()).expect("init");
        let c1 = raw_commit(&repo, None, "one\n");
        let c2 = raw_commit(&repo, Some(c1), "two\n");
        rewind_main(dir.path(), CommitId::new(c2));
        assert_eq!(resolve_main(dir.path()), c2);
        let gc = run_tool(
            std::process::Command::new("git")
                .arg("-C")
                .arg(dir.path())
                .args(["gc", "--quiet"]),
            TOOL_TIMEOUT,
        )
        .map(|o| o.status)
        .expect("run git gc");
        assert!(gc.success(), "git gc failed");
        let packed = std::fs::read_to_string(dir.path().join("packed-refs")).expect("packed-refs");
        assert!(packed.contains(&c2.to_string()), "{packed}");
        assert!(!dir.path().join("refs").join("heads").join("main").exists());

        rewind_main(dir.path(), CommitId::new(c1));
        assert_eq!(resolve_main(dir.path()), c1);
        assert_eq!(
            std::fs::read_to_string(dir.path().join(sigillr_store::VERIFIED_MARKER))
                .expect("marker"),
            format!("{c1}\n")
        );

        // a backup copy skips the lock and keeps the head
        std::fs::write(dir.path().join(sigillr_store::LOCK_FILE), b"held").expect("lock");
        let backup = tempfile::tempdir().expect("tempdir");
        let to = backup.path().join("copy");
        copy_registry(dir.path(), &to);
        assert!(!to.join(sigillr_store::LOCK_FILE).exists());
        assert_eq!(resolve_main(&to), c1);
    }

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

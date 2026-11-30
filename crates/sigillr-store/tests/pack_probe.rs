//! What the packer rests on: a reader that has loaded a pack's index, but not mapped its data,
//! still reads an object after that pack is moved out of `objects/pack`, when another pack holds
//! the object too. Builds its packs with the git CLI; skips, saying why, when `git` is missing.

use std::path::{Path, PathBuf};
use std::process::Command;

fn have_git() -> bool {
    Command::new("git")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn git(dir: &Path, args: &[&str], stdin: Option<&[u8]>) -> String {
    use std::io::Write;
    let mut cmd = Command::new("git");
    cmd.current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@t")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@t")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().expect("git runs");
    {
        let mut si = child.stdin.take().unwrap();
        if let Some(input) = stdin {
            si.write_all(input).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn commit_file(dir: &Path, name: &str, content: &str) -> String {
    std::fs::write(dir.join(name), content).unwrap();
    git(dir, &["add", name], None);
    git(dir, &["commit", "-q", "-m", name], None);
    git(dir, &["rev-parse", "HEAD"], None)
}

fn packs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir.join(".git/objects/pack"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "idx"))
        .collect();
    v.sort();
    v
}

#[test]
fn reader_survives_pack_moved_before_mapping() {
    if !have_git() {
        eprintln!("skipped: reader_survives_pack_moved_before_mapping needs `git` on PATH");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let w = tmp.path().join("w");
    std::fs::create_dir(&w).unwrap();
    git(&w, &["init", "-q", "-b", "main"], None);

    // First pack: commit A and its objects.
    let a = commit_file(&w, "a.txt", "first pack\n");
    git(&w, &["repack", "-q", "-d"], None);
    let first = packs(&w);
    assert_eq!(first.len(), 1);

    // Second pack: commit B's objects only (repack without -a packs only loose objects).
    let b = commit_file(&w, "b.txt", "second pack\n");
    git(&w, &["repack", "-q", "-d"], None);
    let both = packs(&w);
    assert_eq!(both.len(), 2);
    let second_idx = both.iter().find(|p| !first.contains(p)).unwrap().clone();

    let repo = gix::open_opts(w.join(".git"), gix::open::Options::isolated())
        .unwrap()
        .into_sync();
    let local = repo.to_thread_local();
    // A miss loads every index (and refreshes); no pack's data is mapped by it.
    let missing = gix::ObjectId::from_hex(b"0123456789abcdef0123456789abcdef01234567").unwrap();
    assert!(local.try_find_object(missing).unwrap().is_none());
    // Read one object of the first pack only.
    let a_id = gix::ObjectId::from_hex(a.as_bytes()).unwrap();
    assert_eq!(
        local.find_object(a_id).unwrap().kind,
        gix::object::Kind::Commit
    );

    // A third pack, written meanwhile, holds every object (B's too).
    let all = git(&w, &["rev-list", "--objects", "--all"], None);
    let ids: String = all
        .lines()
        .map(|l| format!("{}\n", l.split(' ').next().unwrap()))
        .collect();
    git(
        &w,
        &["pack-objects", "-q", ".git/objects/pack/pack"],
        Some(ids.as_bytes()),
    );
    assert_eq!(packs(&w).len(), 3);

    // Move the second pack away: its index was loaded, its data never mapped.
    let away = tmp.path().join("away");
    std::fs::create_dir(&away).unwrap();
    let second_pack = second_idx.with_extension("pack");
    for p in [&second_idx, &second_pack] {
        std::fs::rename(p, away.join(p.file_name().unwrap())).unwrap();
    }

    let b_id = gix::ObjectId::from_hex(b.as_bytes()).unwrap();
    let obj = local
        .find_object(b_id)
        .expect("the handle that loaded the moved pack's index reads B from the third pack");
    assert_eq!(obj.kind, gix::object::Kind::Commit);
    let tree = obj.into_commit().tree().unwrap();
    let entry = tree.find_entry("b.txt").expect("b.txt in B's tree");
    let blob = entry.object().unwrap();
    assert_eq!(blob.data.as_slice(), b"second pack\n");
    // A fresh thread-local handle from the same shared store reads it too.
    let fresh = repo.to_thread_local();
    assert_eq!(
        fresh.find_object(b_id).unwrap().kind,
        gix::object::Kind::Commit
    );
}

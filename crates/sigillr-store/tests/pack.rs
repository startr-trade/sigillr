//! DEF-026: the registry packs itself in-process, beside its commits, and packing changes no
//! object, ref or commit.

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use gix::ObjectId;
use sigillr_store::{MAIN, PackPolicy, Registry};
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::{register_n, register_request};
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-11-30 10:00:00 UTC);

/// The registry of `tr` opened again with `policy`.
fn open_with(tr: &mut TempRegistry, policy: PackPolicy) -> Registry {
    tr.close();
    let mut cfg = tr.config().clone();
    cfg.pack = policy;
    Registry::open(&cfg).expect("open")
}

fn no_grace() -> PackPolicy {
    PackPolicy {
        grace: Duration::ZERO,
        ..PackPolicy::default()
    }
}

/// Files under `objects/<2hex>/`.
fn loose_files(repo: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(repo.join("objects")).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            for f in std::fs::read_dir(e.path()).unwrap() {
                out.push(format!(
                    "{name}/{}",
                    f.unwrap().file_name().to_string_lossy()
                ));
            }
        }
    }
    out
}

fn packs(repo: &Path) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = std::fs::read_dir(repo.join("objects/pack"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "pack"))
        .collect();
    v.sort();
    v
}

fn have_git() -> bool {
    run_tool(
        std::process::Command::new("git").arg("--version"),
        TOOL_TIMEOUT,
    )
    .is_ok_and(|o| o.status.success())
}

fn git_ok(repo: &Path, args: &[&str]) {
    let out = run_tool(
        std::process::Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args),
        TOOL_TIMEOUT,
    )
    .expect("git runs");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn pack_pass_packs_every_loose_object() {
    let mut tr = TempRegistry::new();
    let reg = open_with(&mut tr, no_grace());
    register_n(&reg, 300, NOW);
    assert!(!loose_files(tr.path()).is_empty());
    let first = reg.housekeep().expect("first pass");
    assert!(first.packed > 0, "{first:?}");
    reg.housekeep().expect("second pass");
    assert_eq!(loose_files(tr.path()), Vec::<String>::new());
    let read = reg
        .reader()
        .rehash_all(reg.head())
        .expect("every object reads");
    assert!(read > 300, "{read} objects read");
    if have_git() {
        git_ok(tr.path(), &["fsck", "--strict", "--no-dangling"]);
        for p in packs(tr.path()) {
            git_ok(
                tr.path(),
                &["verify-pack", p.with_extension("idx").to_str().unwrap()],
            );
        }
    } else {
        println!("skipped the git checks: the git CLI is not installed");
    }
}

#[test]
fn pack_runs_beside_commits() {
    let mut tr = TempRegistry::new();
    let reg = Arc::new(open_with(&mut tr, no_grace()));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let packer = {
        let reg = Arc::clone(&reg);
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let mut passes = 0;
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                reg.housekeep().expect("a pass beside commits");
                passes += 1;
            }
            passes
        })
    };
    let writers: Vec<_> = (0..4)
        .map(|t| {
            let reg = Arc::clone(&reg);
            std::thread::spawn(move || {
                for i in (1..=400).filter(|i| i % 4 == t) {
                    reg.register(register_request(i, NOW), NOW)
                        .expect("every commit succeeds");
                }
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let passes = packer.join().unwrap();
    assert!(passes > 0);
    // the writer was never stopped
    reg.register(register_request(401, NOW), NOW)
        .expect("writes go on");
    let last = reg.housekeep().expect("final pass");
    assert_eq!(last.loose, 0, "{last:?}");
    assert_eq!(loose_files(tr.path()), Vec::<String>::new());
    reg.reader()
        .rehash_all(reg.head())
        .expect("every object reads");
}

/// The commit chain from `head` to the root, each with its tree.
fn chain(repo: &gix::Repository, head: ObjectId) -> Vec<(ObjectId, ObjectId)> {
    let mut out = Vec::new();
    let mut c = Some(head);
    while let Some(id) = c {
        let commit = repo.find_commit(id).unwrap();
        out.push((id, commit.tree_id().unwrap().detach()));
        c = commit.parent_ids().next().map(|p| p.detach());
    }
    out
}

/// Every object id under `tree`, recursively, with its path.
fn tree_ids(repo: &gix::Repository, tree: ObjectId, prefix: &str, out: &mut Vec<String>) {
    let t = repo.find_tree(tree).unwrap();
    for e in t.iter() {
        let e = e.unwrap();
        let path = format!("{prefix}{}", e.filename());
        out.push(format!("{path} {}", e.oid()));
        if e.mode().is_tree() {
            tree_ids(repo, e.oid().to_owned(), &format!("{path}/"), out);
        }
    }
}

fn state(path: &Path) -> (Vec<(ObjectId, ObjectId)>, Vec<String>, String, String) {
    let repo = gix::open_opts(path, gix::open::Options::isolated()).unwrap();
    let head = repo.find_reference(MAIN).unwrap().id().detach();
    let commits = chain(&repo, head);
    let mut trees = Vec::new();
    for (_, t) in &commits {
        tree_ids(&repo, *t, "", &mut trees);
    }
    let main = std::fs::read_to_string(path.join(MAIN)).unwrap();
    let reflog = std::fs::read_to_string(path.join("logs").join(MAIN)).unwrap();
    (commits, trees, main, reflog)
}

#[test]
fn pack_never_changes_history_or_refs() {
    let mut tr = TempRegistry::new();
    let reg = open_with(&mut tr, no_grace());
    // two packs of about the same size, so a geometric merge takes both
    for i in 1..=30 {
        reg.register(register_request(i, NOW), NOW)
            .expect("register");
    }
    reg.housekeep().expect("first pass");
    for i in 31..=60 {
        reg.register(register_request(i, NOW), NOW)
            .expect("register");
    }
    let before = state(tr.path());
    reg.housekeep().expect("second pass");
    assert_eq!(packs(tr.path()).len(), 2, "two batch packs");
    drop(reg);
    let reg = open_with(
        &mut tr,
        PackPolicy {
            merge_min_age: Duration::ZERO,
            ..no_grace()
        },
    );
    let merged = reg.housekeep().expect("merging pass");
    assert!(merged.merged >= 2, "{merged:?}");
    assert_eq!(state(tr.path()), before);
    reg.reader()
        .rehash_all(reg.head())
        .expect("every object reads after the merge");
}

#[test]
fn pack_count_stays_bounded_under_frequent_passes() {
    let mut tr = TempRegistry::new();
    let reg = open_with(&mut tr, no_grace());
    for i in 1..=40 {
        reg.register(register_request(i, NOW), NOW)
            .expect("register");
        let r = reg.housekeep().expect("pass");
        assert!(r.packed > 0, "pass {i} packed the new objects: {r:?}");
        let n = packs(tr.path()).len();
        assert!(n <= 8, "pass {i} left {n} young packs");
    }
    let read = reg
        .reader()
        .rehash_all(reg.head())
        .expect("every object reads");
    assert!(read > 40, "{read} objects read");
    reg.register(register_request(41, NOW), NOW)
        .expect("writes go on");
}

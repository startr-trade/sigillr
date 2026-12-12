//! One test program per crate (MNT-005): a crate's integration tests live under `tests/all/`,
//! each file a module of `tests/all.rs` (the one program `cargo test` builds and runs) and also a
//! test program of its own, declared in the crate's `Cargo.toml` with `test = false`, that is built
//! only when named (`cargo test -p <crate> --test <name>`).
//!
//! The guard, for every workspace crate: every `.rs` file directly under `tests/all/` is a module
//! of `tests/all.rs` and every module there has its file; every such file has its `[[test]]` entry
//! with `test = false` and the right path, and no entry names a missing file; and a crate with
//! more than one `.rs` file directly under `tests/` fails, naming the files.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use sigillr_archtest::{cargo_root, repo_root, under_tool_root};

/// The stems of the `.rs` files directly under `dir`, sorted; none when `dir` is missing.
fn rs_stems(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return vec![];
    };
    let mut stems: Vec<String> = entries
        .map(|e| e.expect("directory entry").path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "rs"))
        .map(|p| {
            p.file_stem()
                .expect("file stem")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    stems.sort();
    stems
}

/// The modules `all.rs` declares: (module name, the `#[path]` just before it, if any).
fn all_modules(src: &str) -> Vec<(String, Option<String>)> {
    let mut out = vec![];
    let mut path = None;
    for line in src.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("#[path = \"") {
            path = rest.strip_suffix("\"]").map(str::to_owned);
        } else if let Some(name) = line.strip_prefix("mod ").and_then(|r| r.strip_suffix(';')) {
            out.push((name.trim().to_owned(), path.take()));
        } else if !line.is_empty() && !line.starts_with("//") {
            path = None;
        }
    }
    out
}

/// The `[[test]]` entries of a manifest: (name, path, the `test` flag).
fn test_entries(manifest: &str) -> Vec<(String, Option<String>, Option<bool>)> {
    let v: toml::Table = manifest.parse().expect("Cargo.toml parses");
    let Some(tests) = v.get("test").and_then(|t| t.as_array()) else {
        return vec![];
    };
    tests
        .iter()
        .map(|t| {
            (
                t.get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                t.get("path").and_then(|p| p.as_str()).map(str::to_owned),
                t.get("test").and_then(toml::Value::as_bool),
            )
        })
        .collect()
}

/// What is wrong with the test layout of the crate at `dir`, named by `label` (its repository
/// path) in each message.
fn layout_problems(dir: &Path, label: &str) -> Vec<String> {
    let mut problems = vec![];
    let tests = dir.join("tests");
    let top = rs_stems(&tests);
    if top.len() > 1 {
        problems.push(format!(
            "{label}/tests holds more than one test file ({}): a new test file belongs under \
             tests/all/, with a module line in tests/all.rs and a [[test]] entry",
            top.iter()
                .map(|s| format!("tests/{s}.rs"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let all_dir = tests.join("all");
    let all_rs = tests.join("all.rs");
    if !all_dir.is_dir() && !all_rs.is_file() {
        return problems;
    }
    let files = rs_stems(&all_dir);
    let modules = match fs::read_to_string(&all_rs) {
        Ok(src) => all_modules(&src),
        Err(_) => {
            problems.push(format!("{label}/tests/all/ has no tests/all.rs"));
            vec![]
        }
    };
    for f in &files {
        let want = format!("all/{f}.rs");
        if !modules
            .iter()
            .any(|(m, p)| m == f && p.as_deref() == Some(&want))
        {
            problems.push(format!(
                "{label}/tests/all/{f}.rs is not a module of tests/all.rs \
                 (#[path = \"{want}\"] mod {f};)"
            ));
        }
    }
    for (m, p) in &modules {
        let file_there = p
            .as_deref()
            .is_some_and(|p| p == format!("all/{m}.rs") && tests.join(p).is_file());
        if !file_there {
            problems.push(format!(
                "{label}/tests/all.rs declares module {m} without its file tests/all/{m}.rs"
            ));
        }
    }
    let manifest = fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default();
    let entries = test_entries(&manifest);
    for f in &files {
        let want = format!("tests/all/{f}.rs");
        if !entries
            .iter()
            .any(|(n, p, t)| n == f && p.as_deref() == Some(&want) && *t == Some(false))
        {
            problems.push(format!(
                "{label}/tests/all/{f}.rs has no [[test]] entry in Cargo.toml \
                 (name = \"{f}\", path = \"{want}\", test = false)"
            ));
        }
    }
    for (n, p, _) in &entries {
        if let Some(p) = p
            && !dir.join(p).is_file()
        {
            problems.push(format!(
                "{label}/Cargo.toml names test program {n} whose file {p} is missing"
            ));
        }
    }
    problems
}

/// Every workspace crate's directory with its repository path, sorted.
fn crates() -> Vec<(PathBuf, String)> {
    let mut out: Vec<(PathBuf, String)> = fs::read_dir(repo_root().join("crates"))
        .expect("crates/")
        .map(|e| e.expect("directory entry").path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .map(|p| {
            let label = format!(
                "crates/{}",
                p.file_name().expect("crate dir name").to_string_lossy()
            );
            (p, label)
        })
        .collect();
    out.sort();
    out
}

/// R-1: each crate's integration tests are modules of its one program, `tests/all.rs`, and the
/// crate holds no other test program that `cargo test` would build.
#[test]
fn all_tests_run_from_one_program() {
    let mut problems = vec![];
    let mut programs = 0;
    for (dir, label) in crates() {
        if dir.join("tests/all.rs").is_file() {
            programs += 1;
        }
        problems.extend(layout_problems(&dir, &label));
    }
    assert!(programs > 0, "no crate has a tests/all.rs");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// R-2: `cargo metadata` lists, for each file under `tests/all/`, a test program of that name that
/// is built only when named (`test = false`), beside the `all` program that runs by default.
#[test]
fn single_test_program_builds_on_demand() {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .current_dir(cargo_root())
        .output()
        .expect("cannot run cargo metadata");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("metadata JSON");
    let mut problems = vec![];
    let mut checked = 0;
    for p in v["packages"].as_array().expect("packages") {
        let manifest = PathBuf::from(p["manifest_path"].as_str().expect("manifest_path"));
        if !under_tool_root(&manifest) {
            continue;
        }
        let dir = manifest.parent().expect("crate dir");
        let files = rs_stems(&dir.join("tests/all"));
        if files.is_empty() {
            continue;
        }
        let name = p["name"].as_str().expect("package name");
        let targets = p["targets"].as_array().expect("targets");
        let test_target = |n: &str| {
            targets.iter().find(|t| {
                t["name"] == n
                    && t["kind"]
                        .as_array()
                        .is_some_and(|k| k.contains(&"test".into()))
            })
        };
        match test_target("all") {
            Some(t) if t["test"] == true => {}
            _ => problems.push(format!("{name}: no test program `all` run by default")),
        }
        for f in &files {
            let want = dir.join("tests/all").join(format!("{f}.rs"));
            match test_target(f) {
                Some(t)
                    if t["test"] == false
                        && t["src_path"].as_str().map(PathBuf::from) == Some(want.clone()) =>
                {
                    checked += 1;
                }
                _ => problems.push(format!(
                    "{name}: no test program `{f}` with test = false at {}",
                    want.display()
                )),
            }
        }
    }
    assert!(checked > 0, "no single test program found");
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// A fresh, empty directory under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("sigillr-test-layout-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("tests/all")).expect("create scratch tree");
    dir
}

fn write(dir: &Path, rel: &str, text: &str) {
    fs::write(dir.join(rel), text).expect("write fixture file");
}

/// R-3: the checker names a stray test file beside `all.rs`, a file that is not a module of
/// `all.rs`, a module without its file, a file without its `[[test]]` entry, and an entry whose
/// file is missing; a tree in order passes.
#[test]
fn unregistered_test_file_is_refused() {
    let entry =
        |n: &str| format!("[[test]]\nname = \"{n}\"\npath = \"tests/all/{n}.rs\"\ntest = false\n");
    let manifest = format!("[package]\nname = \"x\"\n\n{}", entry("a"));

    let good = scratch("good");
    write(&good, "Cargo.toml", &manifest);
    write(
        &good,
        "tests/all.rs",
        "// one program\n#[path = \"all/a.rs\"]\nmod a;\n",
    );
    write(&good, "tests/all/a.rs", "#[test]\nfn t() {}\n");
    assert_eq!(layout_problems(&good, "crates/x"), Vec::<String>::new());

    let stray = scratch("stray");
    write(&stray, "Cargo.toml", &manifest);
    write(&stray, "tests/all.rs", "#[path = \"all/a.rs\"]\nmod a;\n");
    write(&stray, "tests/all/a.rs", "");
    write(&stray, "tests/b.rs", "");
    let p = layout_problems(&stray, "crates/x");
    assert_eq!(p.len(), 1, "{p:?}");
    assert!(p[0].contains("tests/b.rs"), "{p:?}");

    let unlisted = scratch("unlisted");
    write(&unlisted, "Cargo.toml", &manifest);
    write(
        &unlisted,
        "tests/all.rs",
        "#[path = \"all/a.rs\"]\nmod a;\n",
    );
    write(&unlisted, "tests/all/a.rs", "");
    write(&unlisted, "tests/all/c.rs", "");
    let p = layout_problems(&unlisted, "crates/x");
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p[0].contains("tests/all/c.rs is not a module"), "{p:?}");
    assert!(
        p[1].contains("tests/all/c.rs has no [[test]] entry"),
        "{p:?}"
    );

    let missing = scratch("missing");
    write(
        &missing,
        "Cargo.toml",
        &format!("{manifest}\n{}", entry("gone")),
    );
    write(
        &missing,
        "tests/all.rs",
        "#[path = \"all/a.rs\"]\nmod a;\n#[path = \"all/d.rs\"]\nmod d;\n",
    );
    write(&missing, "tests/all/a.rs", "");
    let p = layout_problems(&missing, "crates/x");
    assert_eq!(p.len(), 2, "{p:?}");
    assert!(p[0].contains("declares module d"), "{p:?}");
    assert!(p[1].contains("test program gone"), "{p:?}");

    let flat = scratch("flat");
    write(&flat, "Cargo.toml", "[package]\nname = \"x\"\n");
    write(&flat, "tests/one.rs", "");
    fs::remove_dir(flat.join("tests/all")).expect("remove empty tests/all");
    assert_eq!(layout_problems(&flat, "crates/x"), Vec::<String>::new());

    for d in [good, stray, unlisted, missing, flat] {
        let _ = fs::remove_dir_all(d);
    }
}

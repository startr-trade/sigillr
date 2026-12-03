//! DEF-007: registry objects are read only through `sigillr-store`'s checked read, which rehashes
//! every object and refuses one whose content does not match its id. No product source outside
//! `crates/sigillr-store/src/checked.rs` calls a gix object-read API, and no crate but
//! `sigillr-store` depends on gix (dev-dependencies aside).

use std::path::{Path, PathBuf};

use sigillr_archtest::repo_root;

/// gix calls that read an object's bytes, or make gix read them itself.
const READ_APIS: &[&str] = &[
    "find_object(",
    "try_find_object(",
    "find_commit(",
    "find_tree(",
    "find_blob(",
    "find_tag(",
    "lookup_entry_by_path(",
    "lookup_entry(",
    ".edit_tree(",
    "peel_to_commit",
    "peel_to_tree",
    ".objects.try_find(",
    ".objects.find(",
];

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let path = e.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// The crates under `crates/`, by directory name.
fn crates() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = std::fs::read_dir(repo_root().join("crates"))
        .expect("crates/")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .map(|p| {
            (
                p.file_name().expect("name").to_string_lossy().into_owned(),
                p,
            )
        })
        .collect();
    out.sort();
    out
}

#[test]
fn registry_objects_are_read_only_through_checked() {
    let checked = repo_root()
        .join("crates")
        .join("sigillr-store")
        .join("src")
        .join("checked.rs");
    let mut found = Vec::new();
    for (name, dir) in crates() {
        if name == "sigillr-testkit" || name == "sigillr-archtest" {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        files.sort();
        for file in files {
            if file == checked {
                continue;
            }
            let text = std::fs::read_to_string(&file).expect("read source");
            for (n, line) in text.lines().enumerate() {
                // test modules may read objects directly to set up a case
                if line.trim_start().starts_with("#[cfg(test)]") {
                    break;
                }
                for token in READ_APIS {
                    if line.contains(token) {
                        let rel = file.strip_prefix(repo_root()).unwrap_or(&file);
                        found.push(format!("{}:{}: `{token}`", rel.display(), n + 1));
                    }
                }
            }
        }
    }
    found.extend(gix_dependents());
    assert!(
        found.is_empty(),
        "registry objects read outside sigillr-store's checked.rs, or gix depended on outside \
         sigillr-store (the test-only testkit aside):\n{}",
        found.join("\n")
    );
}

/// Every crate other than `sigillr-store` (and the test-only `sigillr-testkit`) that lists gix
/// under `[dependencies]`.
fn gix_dependents() -> Vec<String> {
    let mut found = Vec::new();
    for (name, dir) in crates() {
        let text = std::fs::read_to_string(dir.join("Cargo.toml")).expect("Cargo.toml");
        let mut in_deps = false;
        for (n, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.starts_with('[') {
                in_deps = t == "[dependencies]";
                continue;
            }
            let key = t.split(['=', '.', ' ']).next().unwrap_or("");
            if in_deps && key == "gix" && name != "sigillr-store" && name != "sigillr-testkit" {
                found.push(format!("crates/{name}/Cargo.toml:{}: {t}", n + 1));
            }
        }
    }
    found
}

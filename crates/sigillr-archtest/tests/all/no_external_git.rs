//! DEF-026: the service runs no `git` program. The image holds none, so housekeeping that
//! shelled out to it never ran; the registry is packed in-process instead. No product source of
//! any crate under `crates/` (the text before its `#[cfg(test)]`) runs `git`. The test-support
//! crates (`sigillr-testkit`, `sigillr-archtest`) are not shipped and are not checked.

use std::path::{Path, PathBuf};

use sigillr_archtest::repo_root;

/// Product sources that run `git` on the person's own machine, never in the service, with the
/// reason: (repository path, reason).
const CLIENT_SIDE: &[(&str, &str)] = &[(
    "crates/sigillr/src/git/commit.rs",
    "FTR-005: `sigillr verify-commit` and `sigillr allowed-signers` read the person's own repository \
     and git config with the git they verify with; no service code path calls them",
)];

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

#[test]
fn store_runs_no_external_git() {
    let mut found = Vec::new();
    let mut checked = 0;
    for e in std::fs::read_dir(repo_root().join("crates")).expect("crates/") {
        let dir = e.expect("entry").path();
        let name = dir
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        if !dir.join("Cargo.toml").is_file()
            || name == "sigillr-testkit"
            || name == "sigillr-archtest"
        {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        for file in files {
            let text = std::fs::read_to_string(&file).expect("read source");
            let product = text.split("#[cfg(test)]").next().unwrap_or("");
            checked += 1;
            let rel = file
                .strip_prefix(repo_root())
                .unwrap_or(&file)
                .to_string_lossy()
                .replace('\\', "/");
            if product.contains("Command::new(\"git\")")
                && !CLIENT_SIDE.iter().any(|(p, _)| *p == rel)
            {
                found.push(file.display().to_string());
            }
        }
    }
    assert!(checked > 50, "only {checked} source files were checked");
    assert!(found.is_empty(), "product sources that run git: {found:?}");
    for (path, reason) in CLIENT_SIDE {
        assert!(!reason.is_empty());
        let text = std::fs::read_to_string(repo_root().join(path)).expect(path);
        assert!(
            text.contains("Command::new(\"git\")"),
            "{path} no longer needs its exemption"
        );
    }
}

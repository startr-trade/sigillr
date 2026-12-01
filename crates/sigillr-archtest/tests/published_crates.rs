//! The release's dry run checks the workspace sources of each published crate, not the packaged
//! tarball, so a library or build script that reads a file outside its own folder would pass there
//! and fail at `cargo publish`. These checks stand in for that part of the packaged build.

use sigillr_archtest::{read, repo_root};
use std::fs;
use std::path::{Path, PathBuf};

/// The crates of the publish job's `PUBLISH_ORDER`.
fn published() -> Vec<String> {
    read(".github/workflows/release.yml")
        .lines()
        .find_map(|l| l.trim().strip_prefix("PUBLISH_ORDER:"))
        .expect("the publish job sets no PUBLISH_ORDER")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// The text of a file up to its first `#[cfg(test)]` line.
fn non_test_part(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("#[cfg(test)]") {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// The string literal that starts at the first `"` of `s`, and the rest after it.
fn literal(s: &str) -> Option<(&str, &str)> {
    let start = s.find('"')? + 1;
    let len = s[start..].find('"')?;
    Some((&s[start..start + len], &s[start + len + 1..]))
}

/// Whether `rel`, taken from `base` (a folder relative to the crate folder), leaves the crate.
fn leaves_crate(base: &Path, rel: &str) -> bool {
    if rel.starts_with('/') {
        return true;
    }
    let mut parts: Vec<String> = base
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .filter(|c| c != ".")
        .collect();
    for p in rel.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return true;
                }
            }
            other => parts.push(other.to_owned()),
        }
    }
    false
}

/// The paths a source reads: `(line, path, relative to the crate folder?)`.
fn paths_read(text: &str, is_build_script: bool) -> Vec<(usize, String, bool)> {
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let n = n + 1;
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        for mac in ["include_str!(", "include_bytes!(", "include!("] {
            let mut rest = line;
            while let Some(at) = rest.find(mac) {
                let after = rest[at + mac.len()..].trim_start();
                if let Some(inner) = after.strip_prefix("concat!(") {
                    if inner.contains("CARGO_MANIFEST_DIR") {
                        if let Some((_, tail)) =
                            literal(inner.split_once("CARGO_MANIFEST_DIR").unwrap().1)
                        {
                            if let Some((p, _)) = literal(&format!("\"{tail}")) {
                                found.push((n, p.to_owned(), true));
                            }
                        }
                    }
                } else if after.starts_with('"') {
                    if let Some((p, _)) = literal(after) {
                        found.push((n, p.to_owned(), false));
                    }
                }
                rest = &rest[at + mac.len()..];
            }
        }
        if let Some(p) = trimmed
            .strip_prefix("#[path")
            .and_then(|r| r.trim_start().strip_prefix('='))
            .and_then(literal)
        {
            found.push((n, p.0.to_owned(), false));
        }
        if is_build_script
            && (line.contains("Path") || line.contains("fs::"))
            && let Some((p, _)) = literal(line)
            && p.contains("..")
        {
            found.push((n, p.to_owned(), true));
        }
    }
    found
}

/// Reports, one per path that leaves the crate: `file:line: path`. `file` is relative to the crate
/// folder.
fn outside_reads(file: &Path, text: &str) -> Vec<String> {
    let is_build_script = file == Path::new("build.rs");
    let folder = file.parent().unwrap_or(Path::new(""));
    paths_read(&non_test_part(text), is_build_script)
        .into_iter()
        .filter(|(_, p, from_crate)| {
            leaves_crate(if *from_crate { Path::new("") } else { folder }, p)
        })
        .map(|(n, p, _)| format!("{}:{n}: {p}", file.display()))
        .collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// Reports for a manifest that sets `include` or `exclude` in `[package]`.
fn package_key_reports(manifest: &str) -> Vec<String> {
    let value: toml::Table = manifest.parse().expect("manifest parses");
    let Some(package) = value.get("package").and_then(|p| p.as_table()) else {
        return Vec::new();
    };
    ["include", "exclude"]
        .iter()
        .filter(|k| package.contains_key(**k))
        .map(|k| format!("[package] sets `{k}`"))
        .collect()
}

#[test]
fn published_crates_read_no_file_outside_their_folder() {
    // The scanner on samples: red until it reports what it must and nothing else.
    let hit = outside_reads(
        Path::new("src/a.rs"),
        "fn a() {}\nconst X: &str = include_str!(\"../../x\");\n",
    );
    assert_eq!(hit, vec!["src/a.rs:2: ../../x".to_string()]);
    assert!(
        outside_reads(
            Path::new("src/a.rs"),
            "const X: &str = include_str!(\"../notices/x\");\n"
        )
        .is_empty()
    );
    assert!(
        outside_reads(
            Path::new("src/a.rs"),
            "fn a() {}\n#[cfg(test)]\nmod t {\n    const X: &str = include_str!(\"../../x\");\n}\n"
        )
        .is_empty()
    );
    assert_eq!(
        outside_reads(
            Path::new("src/a.rs"),
            "const X: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../x\"));\n"
        ),
        vec!["src/a.rs:1: /../x".to_string()]
    );
    assert_eq!(
        outside_reads(Path::new("build.rs"), "let p = std::fs::read(\"../x\");\n"),
        vec!["build.rs:1: ../x".to_string()]
    );
    assert!(outside_reads(Path::new("src/b/mod.rs"), "#[path = \"../c.rs\"]\nmod c;\n").is_empty());
    assert_eq!(
        outside_reads(Path::new("src/b.rs"), "#[path = \"../../c.rs\"]\nmod c;\n"),
        vec!["src/b.rs:1: ../../c.rs".to_string()]
    );
    assert_eq!(
        package_key_reports("[package]\nname = \"x\"\nexclude = [\"a\"]\n"),
        vec!["[package] sets `exclude`".to_string()]
    );
    assert!(package_key_reports("[package]\nname = \"x\"\n").is_empty());

    // The real crates.
    let mut problems = Vec::new();
    let order = published();
    assert!(!order.is_empty());
    for name in &order {
        let dir = repo_root().join("crates").join(name);
        assert!(dir.is_dir(), "{name} has no folder under crates/");
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).expect("manifest");
        for r in package_key_reports(&manifest) {
            problems.push(format!("{name}/Cargo.toml: {r}"));
        }
        let mut files = Vec::new();
        rust_files(&dir.join("src"), &mut files);
        if dir.join("build.rs").is_file() {
            files.push(dir.join("build.rs"));
        }
        for f in files {
            let rel = f
                .strip_prefix(&dir)
                .expect("inside the crate")
                .to_path_buf();
            let text = fs::read_to_string(&f).expect("source");
            for r in outside_reads(&rel, &text) {
                problems.push(format!("{name}/{r}"));
            }
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

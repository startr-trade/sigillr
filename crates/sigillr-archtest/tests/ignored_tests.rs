//! Ignored tests are the PostgreSQL suite and nothing else (FEAT-012, B-039): every ignore
//! attribute in the workspace's Rust code gives a reason that names PostgreSQL, so
//! `make test-pg` (which runs exactly the ignored tests) stays that suite.

mod archtest {
    use std::fs;
    use std::path::{Path, PathBuf};

    use sigillr_archtest::repo_root;

    /// The attribute, spelled in two parts so this file does not match itself.
    const IGNORE: &str = concat!("#[", "ignore");

    /// Every `.rs` file under `dir`, skipping build output.
    fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries {
            let path = entry.expect("directory entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "target") {
                    continue;
                }
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// The ignore attributes in `src` that do not give a reason naming PostgreSQL,
    /// as `line: text`.
    pub(super) fn offending(src: &str) -> Vec<String> {
        src.lines()
            .enumerate()
            .filter(|(_, line)| line.contains(IGNORE))
            .filter(|(_, line)| {
                let rest = &line[line.find(IGNORE).expect("contains") + IGNORE.len()..];
                let rest = rest.trim_start();
                !(rest.starts_with('=') && rest.contains("PostgreSQL"))
            })
            .map(|(i, line)| format!("{}: {}", i + 1, line.trim()))
            .collect()
    }

    #[test]
    fn ignored_tests_name_postgres() {
        let mut files = Vec::new();
        rust_files(&repo_root().join("crates"), &mut files);
        files.sort();
        assert!(!files.is_empty(), "no Rust files found under crates/");
        let mut bad = Vec::new();
        for file in &files {
            let src = fs::read_to_string(file).expect("read a Rust file");
            for hit in offending(&src) {
                bad.push(format!("{}:{hit}", file.display()));
            }
        }
        assert!(
            bad.is_empty(),
            "an ignored test must say it needs PostgreSQL \
             (`= \"needs PostgreSQL: make test-pg\"`):\n{}",
            bad.join("\n")
        );
    }

    #[test]
    fn ignored_tests_name_postgres_catches_a_bare_or_other_ignore() {
        let bare = format!("{IGNORE}]\nfn a() {{}}");
        let other = format!("{IGNORE} = \"slow\"]\nfn b() {{}}");
        let good = format!("{IGNORE} = \"needs PostgreSQL: make test-pg\"]\nfn c() {{}}");
        assert_eq!(offending(&bare).len(), 1);
        assert_eq!(offending(&other).len(), 1);
        assert!(offending(&good).is_empty());
    }
}

//! Ignored tests are the container suite and nothing else (FEAT-012, B-039): every ignore
//! attribute in the workspace's Rust code gives a reason that names PostgreSQL, or is
//! `needs docker: versitygw` (the audit sink's object store, FTR-001), so `make test-pg` (which
//! runs the ignored tests except the observability binary and the local Sigstore test) stays
//! that suite. Only `crates/sigillr/tests/observability.rs` may also give
//! `needs docker: otel-lgtm` or `needs a Grafana: SIGILLR_OBS_GRAFANA_URL` (FTR-007;
//! `make obs-check` and `make obs-check-remote` run those), and only
//! `crates/sigillr/tests/sigstore_local.rs` may give the local Sigstore test's
//! `needs kind: sigstore` (FEAT-025; skipped by `make test-pg`). And the index's
//! migration files are append-only: each matches the hash `migrations/HASHES` records for it.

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

    /// The reason of the audit sink's object-store tests (FTR-001).
    const VERSITYGW: &str = "\"needs docker: versitygw\"";

    /// The reasons only the observability check's binary may give (FTR-007).
    const OBSERVABILITY: [&str; 2] = [
        "\"needs docker: otel-lgtm\"",
        "\"needs a Grafana: SIGILLR_OBS_GRAFANA_URL\"",
    ];

    /// The file allowed the [`OBSERVABILITY`] reasons.
    const OBSERVABILITY_FILE: &str = "crates/sigillr/tests/observability.rs";

    /// The reason of the local Sigstore test (FEAT-025): its own tier, run by
    /// `make sigstore-test` and the sigstore workflow, never by `make test-pg`.
    const SIGSTORE: &str = "\"needs kind: sigstore\"";

    /// The one file that may use [`SIGSTORE`].
    const SIGSTORE_FILE: &str = "crates/sigillr/tests/sigstore_local.rs";

    /// The ignore attributes in `src` that do not give a reason naming PostgreSQL (or the
    /// versitygw reason), as `line: text`.
    pub(super) fn offending(src: &str) -> Vec<String> {
        offending_in(src, false, false)
    }

    /// [`offending`], where `observability` allows the observability check's reasons too, and
    /// `sigstore` the local Sigstore reason.
    pub(super) fn offending_in(src: &str, observability: bool, sigstore: bool) -> Vec<String> {
        src.lines()
            .enumerate()
            .filter(|(_, line)| line.contains(IGNORE))
            .filter(|(_, line)| {
                let rest = &line[line.find(IGNORE).expect("contains") + IGNORE.len()..];
                let rest = rest.trim_start();
                let obs = observability && OBSERVABILITY.iter().any(|r| rest.contains(r));
                !(rest.starts_with('=')
                    && (rest.contains("PostgreSQL")
                        || rest.contains(VERSITYGW)
                        || obs
                        || (sigstore && rest.contains(SIGSTORE))))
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
        let obs_file = repo_root().join(OBSERVABILITY_FILE);
        for file in &files {
            let src = fs::read_to_string(file).expect("read a Rust file");
            let sigstore = file.ends_with(SIGSTORE_FILE);
            for hit in offending_in(&src, *file == obs_file, sigstore) {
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
        let vgw = format!("{IGNORE} = \"needs docker: versitygw\"]\nfn d() {{}}");
        let minio = format!("{IGNORE} = \"needs docker: MinIO\"]\nfn e() {{}}");
        assert_eq!(offending(&bare).len(), 1);
        assert_eq!(offending(&other).len(), 1);
        assert!(offending(&good).is_empty());
        assert!(offending(&vgw).is_empty());
        assert_eq!(offending(&minio).len(), 1);
        let lgtm = format!("{IGNORE} = \"needs docker: otel-lgtm\"]\nfn f() {{}}");
        let grafana =
            format!("{IGNORE} = \"needs a Grafana: SIGILLR_OBS_GRAFANA_URL\"]\nfn g() {{}}");
        assert_eq!(offending(&lgtm).len(), 1, "only the observability binary");
        assert_eq!(
            offending(&grafana).len(),
            1,
            "only the observability binary"
        );
        assert!(offending_in(&lgtm, true, false).is_empty());
        assert!(offending_in(&grafana, true, false).is_empty());
        let kind = format!("{IGNORE} = \"needs kind: sigstore\"]\nfn f() {{}}");
        // The Sigstore tier only in its own file.
        assert!(offending_in(&kind, false, true).is_empty());
        assert_eq!(offending(&kind).len(), 1);
        assert_eq!(offending_in(&bare, false, true).len(), 1);
    }

    /// `make test-pg` runs the ignored tests but not the Sigstore tier (FEAT-025), in both its
    /// nextest and its libtest branch.
    #[test]
    fn test_pg_skips_the_sigstore_tier() {
        let makefile = fs::read_to_string(repo_root().join("Makefile")).expect("Makefile");
        let recipe: Vec<&str> = makefile
            .lines()
            .skip_while(|l| !l.starts_with("test-pg:"))
            .skip(1)
            .take_while(|l| {
                l.starts_with('\t')
                    || l.starts_with("if")
                    || l.starts_with("else")
                    || l.starts_with("endif")
            })
            .collect();
        let runs: Vec<&&str> = recipe
            .iter()
            .filter(|l| l.contains("--ignored") || l.contains("--run-ignored"))
            .collect();
        assert_eq!(
            runs.len(),
            2,
            "test-pg has a nextest and a libtest run: {recipe:?}"
        );
        for run in runs {
            assert!(
                run.contains("not binary(sigstore_local)")
                    || run.contains("--skip cosign_signs_and_verifies_with_local_sigillr_issuer"),
                "test-pg must skip the Sigstore tier: {run}"
            );
        }
    }

    /// CI's `integration` job pulls the versitygw image by the digest the audit harness pins
    /// (FTR-001 T3), so both change together.
    #[test]
    fn ci_pulls_the_versitygw_image_the_harness_pins() {
        let root = repo_root();
        let harness =
            fs::read_to_string(root.join("crates/sigillr-audit/tests/support/versitygw.rs"))
                .expect("the versitygw harness");
        let image = harness
            .split('"')
            .find(|s| s.starts_with("versity/versitygw@sha256:"))
            .expect("the harness pins versitygw by digest");
        let ci = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("ci.yml");
        assert!(ci.contains(image), "ci.yml must pull {image}");
    }

    /// `migrations/HASHES` lines (`<sha256 hex>  <file>`) as (file, hash).
    fn recorded_hashes(text: &str) -> Vec<(String, String)> {
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let (hash, file) = l
                    .split_once(char::is_whitespace)
                    .unwrap_or_else(|| panic!("HASHES line without a file name: {l:?}"));
                (file.trim().to_owned(), hash.trim().to_owned())
            })
            .collect()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn index_migrations_append_only() {
        let dir = repo_root()
            .join("crates")
            .join("sigillr-index")
            .join("migrations");
        let mut files: Vec<String> = fs::read_dir(&dir)
            .expect("read crates/sigillr-index/migrations")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".sql"))
            .collect();
        files.sort();
        assert!(!files.is_empty(), "no migration files");
        let recorded = recorded_hashes(
            &fs::read_to_string(dir.join("HASHES")).expect("read migrations/HASHES"),
        );
        let mut problems = Vec::new();
        for (file, hash) in &recorded {
            match fs::read(dir.join(file)) {
                Ok(bytes) if sha256_hex(&bytes) == *hash => {}
                Ok(_) => problems.push(format!(
                    "{file} was edited after its hash was recorded; add a new migration instead"
                )),
                Err(_) => problems.push(format!("{file} is recorded in HASHES but was removed")),
            }
        }
        for file in &files {
            if !recorded.iter().any(|(f, _)| f == file) {
                problems.push(format!(
                    "{file} has no line in HASHES (`sha256sum {file} >> HASHES`)"
                ));
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
}

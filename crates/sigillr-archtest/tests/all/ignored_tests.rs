//! Ignored tests are the container suite and nothing else (FEAT-012, B-039): every ignore
//! attribute in the workspace's Rust code gives a reason that names PostgreSQL, or is
//! `needs docker: versitygw` (the audit sink's object store, FTR-001), so `make test-pg` (which
//! runs the ignored tests except the observability check's and the local Sigstore test) stays
//! that suite. Only `crates/sigillr/tests/all/observability.rs` may also give
//! `needs docker: otel-lgtm` or `needs a Grafana: SIGILLR_OBS_GRAFANA_URL` (FTR-007;
//! `make obs-check` and `make obs-check-remote` run those), and only
//! `crates/sigillr/tests/all/sigstore_local.rs` may give the local Sigstore test's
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
    const OBSERVABILITY_FILE: &str = "crates/sigillr/tests/all/observability.rs";

    /// The reason of the local Sigstore test (FEAT-025): its own tier, run by
    /// `make sigstore-test` and the sigstore workflow, never by `make test-pg`.
    const SIGSTORE: &str = "\"needs kind: sigstore\"";

    /// The one file that may use [`SIGSTORE`].
    const SIGSTORE_FILE: &str = "crates/sigillr/tests/all/sigstore_local.rs";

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

    /// The test kit's PostgreSQL server (`sigillr_testkit::pg`): a function that names it
    /// starts the server, or a container for it when no database address is set.
    const PG_SERVER: &str = "TestDb";

    /// `src` with every comment, string literal and character literal blanked to spaces, so
    /// braces and names inside them do not count. Byte offsets and line breaks are kept.
    fn code_only(src: &str) -> Vec<u8> {
        let b = src.as_bytes();
        let mut out = b.to_vec();
        let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
            for c in &mut out[from..to] {
                if *c != b'\n' {
                    *c = b' ';
                }
            }
        };
        let mut i = 0;
        while i < b.len() {
            let ident_before = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            if b[i..].starts_with(b"//") {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(b.len(), |p| i + p);
                blank(&mut out, i, end);
                i = end;
            } else if b[i..].starts_with(b"/*") {
                let (mut depth, mut j) = (1, i + 2);
                while j < b.len() && depth > 0 {
                    if b[j..].starts_with(b"/*") {
                        depth += 1;
                        j += 2;
                    } else if b[j..].starts_with(b"*/") {
                        depth -= 1;
                        j += 2;
                    } else {
                        j += 1;
                    }
                }
                blank(&mut out, i, j);
                i = j;
            } else if !ident_before && (b[i] == b'r' || b[i..].starts_with(b"br")) && {
                let k = i + if b[i] == b'b' { 2 } else { 1 };
                let hashes = b[k..].iter().take_while(|&&c| c == b'#').count();
                b.get(k + hashes) == Some(&b'"')
            } {
                let k = i + if b[i] == b'b' { 2 } else { 1 };
                let hashes = b[k..].iter().take_while(|&&c| c == b'#').count();
                let mut close = vec![b'"'];
                close.extend(std::iter::repeat_n(b'#', hashes));
                let start = k + hashes + 1;
                let end = b[start..]
                    .windows(close.len())
                    .position(|w| w == close.as_slice())
                    .map_or(b.len(), |p| start + p + close.len());
                blank(&mut out, i, end);
                i = end;
            } else if b[i] == b'"' {
                let mut j = i + 1;
                while j < b.len() && b[j] != b'"' {
                    j += if b[j] == b'\\' { 2 } else { 1 };
                }
                let end = (j + 1).min(b.len());
                blank(&mut out, i, end);
                i = end;
            } else if b[i] == b'\'' {
                // A character literal ('x', '\n', '\u{..}'); otherwise a lifetime.
                let end = if b.get(i + 1) == Some(&b'\\') {
                    b[i + 2..]
                        .iter()
                        .position(|&c| c == b'\'')
                        .map(|p| i + 2 + p + 1)
                } else {
                    let ch = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                    (b.get(i + 1 + ch) == Some(&b'\'')).then_some(i + 2 + ch)
                };
                match end {
                    Some(end) => {
                        blank(&mut out, i, end);
                        i = end;
                    }
                    None => i += 1,
                }
            } else {
                i += 1;
            }
        }
        out
    }

    fn is_ident(c: u8) -> bool {
        c.is_ascii_alphanumeric() || c == b'_'
    }

    /// The offsets where the word `word` stands in `code` (not part of a longer name).
    fn words(code: &[u8], word: &str) -> Vec<usize> {
        let w = word.as_bytes();
        code.windows(w.len())
            .enumerate()
            .filter(|&(i, win)| {
                win == w
                    && (i == 0 || !is_ident(code[i - 1]))
                    && code.get(i + w.len()).is_none_or(|&c| !is_ident(c))
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// The offset just past the brace block that opens at `open`.
    fn block_end(code: &[u8], open: usize) -> usize {
        let mut depth = 0usize;
        for (i, &c) in code.iter().enumerate().skip(open) {
            match c {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
        }
        code.len()
    }

    /// The identifier that starts at `at` (after spaces).
    fn ident_at(code: &[u8], at: usize) -> Option<String> {
        let start = at
            + code[at..]
                .iter()
                .take_while(|c| c.is_ascii_whitespace())
                .count();
        let len = code[start..].iter().take_while(|&&c| is_ident(c)).count();
        (len > 0).then(|| String::from_utf8_lossy(&code[start..start + len]).into_owned())
    }

    /// One function of a source file.
    struct Func {
        name: String,
        /// The type of the `impl` block it is in, if any.
        owner: Option<String>,
        /// Its body, comments and strings blanked.
        body: Vec<u8>,
        /// The attribute lines above it, as written.
        attrs: Vec<String>,
    }

    /// The functions of `src`, with the `impl` block each belongs to.
    fn functions(src: &str) -> Vec<Func> {
        let code = code_only(src);
        // impl blocks: (start of body, end of body, type).
        let mut impls = Vec::new();
        for at in words(&code, "impl") {
            let Some(open) = code[at..].iter().position(|&c| c == b'{' || c == b';') else {
                continue;
            };
            if code[at + open] != b'{' {
                continue;
            }
            let head = String::from_utf8_lossy(&code[at + 4..at + open]).into_owned();
            let head = head.rsplit(" for ").next().unwrap_or(&head);
            // Drop generics, then keep the last path segment.
            let mut ty = String::new();
            let mut depth = 0;
            for c in head.chars() {
                match c {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ if depth == 0 => ty.push(c),
                    _ => {}
                }
            }
            let ty = ty.split_whitespace().next().unwrap_or("");
            let ty = ty.rsplit("::").next().unwrap_or(ty).to_owned();
            impls.push((at + open, block_end(&code, at + open), ty));
        }
        let lines: Vec<&str> = src.lines().collect();
        let mut out = Vec::new();
        for at in words(&code, "fn") {
            let Some(name) = ident_at(&code, at + 2) else {
                continue;
            };
            let Some(open) = code[at..].iter().position(|&c| c == b'{' || c == b';') else {
                continue;
            };
            if code[at + open] != b'{' {
                continue;
            }
            let body = code[at + open..block_end(&code, at + open)].to_vec();
            let owner = impls
                .iter()
                .filter(|(s, e, _)| *s < at && at < *e)
                .max_by_key(|(s, _, _)| *s)
                .map(|(_, _, t)| t.clone());
            let line = code[..at].iter().filter(|&&c| c == b'\n').count();
            let attrs = lines[..line]
                .iter()
                .rev()
                .map(|l| l.trim())
                .take_while(|l| l.starts_with("#[") || l.starts_with("//"))
                .filter(|l| l.starts_with("#["))
                .map(str::to_owned)
                .collect();
            out.push(Func {
                name,
                owner,
                body,
                attrs,
            });
        }
        out
    }

    /// Whether `body` calls `f`: a free function by its name (`f(`, `path::f(`), a function of
    /// an `impl` block by its type (`Type::f(`), or from the same block by `Self::f(`.
    fn calls(body: &[u8], caller_owner: Option<&str>, f: &Func) -> bool {
        let followed_by_call = |end: usize| {
            let rest = &body[end..];
            let rest = &rest[rest.iter().take_while(|c| c.is_ascii_whitespace()).count()..];
            rest.starts_with(b"(") || rest.starts_with(b"::<")
        };
        words(body, &f.name).into_iter().any(|at| {
            if !followed_by_call(at + f.name.len()) {
                return false;
            }
            let before = &body[..at];
            match &f.owner {
                None => !before.ends_with(b"."),
                Some(ty) => {
                    let qualified = format!("{ty}::");
                    let by_self = caller_owner == Some(ty.as_str()) && before.ends_with(b"Self::");
                    (before.ends_with(qualified.as_bytes())
                        && before
                            .len()
                            .checked_sub(qualified.len() + 1)
                            .is_none_or(|i| !is_ident(before[i])))
                        || by_self
                }
            }
        })
    }

    /// The files of the modules `file` declares as `mod name;`.
    fn declared_modules(file: &Path, src: &str) -> Vec<PathBuf> {
        let code = code_only(src);
        let dir = file.parent().expect("a file has a directory");
        let mut out = Vec::new();
        for at in words(&code, "mod") {
            let Some(name) = ident_at(&code, at + 3) else {
                continue;
            };
            let after = at + 3 + code[at + 3..].iter().take_while(|&&c| !is_ident(c)).count();
            let rest = &code[after + name.len()..];
            let rest = &rest[rest.iter().take_while(|c| c.is_ascii_whitespace()).count()..];
            if !rest.starts_with(b";") {
                continue;
            }
            for candidate in [
                dir.join(format!("{name}.rs")),
                dir.join(&name).join("mod.rs"),
            ] {
                if candidate.is_file() {
                    out.push(candidate);
                }
            }
        }
        out
    }

    /// The test functions of `file` that are not ignored and reach [`PG_SERVER`], directly or
    /// through a helper in the same file or in a module the file declares (its `support`).
    pub(super) fn fast_tests_needing_postgres(file: &Path) -> Vec<String> {
        let src = fs::read_to_string(file).expect("read a Rust file");
        let own = functions(&src);
        let own_count = own.len();
        let mut all = own;
        let mut pending = declared_modules(file, &src);
        let mut seen = Vec::new();
        while let Some(m) = pending.pop() {
            if seen.contains(&m) {
                continue;
            }
            let msrc = fs::read_to_string(&m).expect("read a module file");
            pending.extend(declared_modules(&m, &msrc));
            all.extend(functions(&msrc));
            seen.push(m);
        }
        let mut reaches: Vec<bool> = all
            .iter()
            .map(|f| !words(&f.body, PG_SERVER).is_empty())
            .collect();
        loop {
            let mut changed = false;
            for i in 0..all.len() {
                if reaches[i] {
                    continue;
                }
                if (0..all.len()).any(|j| {
                    j != i && reaches[j] && calls(&all[i].body, all[i].owner.as_deref(), &all[j])
                }) {
                    reaches[i] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        all.iter()
            .zip(&reaches)
            .take(own_count)
            .filter(|(f, reaches)| {
                let test = f
                    .attrs
                    .iter()
                    .any(|a| a.starts_with("#[test]") || a.contains("::test"));
                let ignored = f.attrs.iter().any(|a| a.starts_with(IGNORE));
                **reaches && test && !ignored
            })
            .map(|(f, _)| f.name.clone())
            .collect()
    }

    /// DEF-013 R-1: the fast tier (`make test`, and CI's test job on Linux, macOS and Windows)
    /// runs no test that needs PostgreSQL. A test that reaches the test kit's server, directly
    /// or through a helper of its file or of the modules that file declares, is in the ignored
    /// tier (`needs PostgreSQL: make test-pg`).
    #[test]
    fn fast_tier_tests_need_no_container() {
        let mut files = Vec::new();
        rust_files(&repo_root().join("crates"), &mut files);
        files.sort();
        let mut bad = Vec::new();
        for file in &files {
            for name in fast_tests_needing_postgres(file) {
                bad.push(format!("{}: {name}", file.display()));
            }
        }
        assert!(
            bad.is_empty(),
            "a test that needs PostgreSQL must be ignored \
             (`= \"needs PostgreSQL: make test-pg\"`):\n{}",
            bad.join("\n")
        );
    }

    #[test]
    fn fast_tier_tests_need_no_container_catches_a_direct_and_a_helper_use() {
        let dir =
            std::env::temp_dir().join(format!("sigillr-archtest-tier-{}", std::process::id()));
        fs::create_dir_all(dir.join("support")).expect("temp dir");
        let support = "pub struct Env { _db: TestDb }\n\
                       impl Env {\n    pub fn new() -> Env { Env { _db: TestDb::new() } }\n}\n";
        fs::write(dir.join("support").join("mod.rs"), support).expect("write support");
        let test = format!(
            "mod support;\n\
             // a comment naming TestDb is not a use\n\
             fn helper() {{ let _ = \"TestDb\"; }}\n\
             fn starts() {{ let _db = sigillr_testkit::pg::TestDb::new(); }}\n\
             #[test]\nfn direct() {{ let _db = TestDb::new(); }}\n\
             #[test]\nfn through_helper() {{ starts(); }}\n\
             #[tokio::test]\nasync fn through_support() {{ let _e = support::Env::new(); }}\n\
             #[test]\n{IGNORE} = \"needs PostgreSQL: make test-pg\"]\nfn ignored() {{ starts(); }}\n\
             #[test]\nfn fast() {{ helper(); let v = vec![1]; let _ = v.len(); }}\n"
        );
        let file = dir.join("t.rs");
        fs::write(&file, test).expect("write test file");
        let mut got = fast_tests_needing_postgres(&file);
        got.sort();
        fs::remove_dir_all(&dir).expect("remove temp dir");
        assert_eq!(got, ["direct", "through_helper", "through_support"]);
    }

    /// `make test-pg` runs the ignored tests but not the Sigstore tier (FEAT-025), in its
    /// nextest archive, nextest source and libtest runs.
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
            3,
            "test-pg has an archive, a nextest and a libtest run: {recipe:?}"
        );
        for run in runs {
            assert!(
                run.contains(
                    "not (binary_id(sigillr::all) and test(/^(observability|sigstore_local)::/))"
                ) || run.contains("--skip cosign_signs_and_verifies_with_local_sigillr_issuer"),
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
            fs::read_to_string(root.join("crates/sigillr-audit/tests/all/support/versitygw.rs"))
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

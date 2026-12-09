//! MNT-012: the benchmark set file `deploy/measure/bench-set.txt` names every bench of the
//! workspace with the budget its header states, and the scripts that run the set keep their rules.

use sigillr_archtest::{read, repo_root};
use std::collections::BTreeSet;

/// One row of the set file.
struct Row {
    crate_: String,
    bench: String,
    direction: String,
    limit: String,
    unit: String,
}

fn rows() -> Vec<Row> {
    read("deploy/measure/bench-set.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .skip(1) // the header line
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 11, "a set row has 11 fields: {l}");
            Row {
                crate_: f[0].into(),
                bench: f[1].into(),
                direction: f[6].into(),
                limit: f[7].into(),
                unit: f[8].into(),
            }
        })
        .collect()
}

/// `(crate, bench)` of every `crates/*/benches/*.rs` file.
fn bench_files() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for c in std::fs::read_dir(repo_root().join("crates")).expect("crates") {
        let c = c.expect("entry").path();
        let Ok(dir) = std::fs::read_dir(c.join("benches")) else {
            continue;
        };
        for b in dir {
            let b = b.expect("entry").path();
            if b.extension().is_some_and(|x| x == "rs") {
                out.insert((
                    c.file_name().unwrap().to_string_lossy().into_owned(),
                    b.file_stem().unwrap().to_string_lossy().into_owned(),
                ));
            }
        }
    }
    out
}

/// The leading comment block of a bench file (the header the budget is stated in).
fn header(crate_: &str, bench: &str) -> String {
    read(&format!("crates/{crate_}/benches/{bench}.rs"))
        .lines()
        .take(40)
        .filter(|l| l.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Every `crates/*/benches/*.rs` file is named in the set file, and every row names a file.
#[test]
fn bench_set_names_every_bench_target() {
    let files = bench_files();
    assert!(!files.is_empty(), "no bench files found");
    let named: BTreeSet<(String, String)> =
        rows().into_iter().map(|r| (r.crate_, r.bench)).collect();
    for f in &files {
        assert!(
            named.contains(f),
            "bench {}/{} has no row in deploy/measure/bench-set.txt",
            f.0,
            f.1
        );
    }
    for n in &named {
        assert!(
            files.contains(n),
            "the set file names {}/{}, which is not a bench file",
            n.0,
            n.1
        );
    }
}

/// `(value in the base unit, base)` of a number and unit; base is `s`, `B`, `per_s` or none.
fn to_base(n: f64, unit: &str) -> Option<(f64, &'static str)> {
    Some(match unit {
        "ns" => (n * 1e-9, "s"),
        "µs" | "us" | "microsecond" | "microseconds" => (n * 1e-6, "s"),
        "ms" => (n * 1e-3, "s"),
        "s" | "second" | "seconds" => (n, "s"),
        "min" | "minute" | "minutes" => (n * 60.0, "s"),
        "KiB" => (n * 1024.0, "B"),
        "MiB" => (n * 1048576.0, "B"),
        "GiB" => (n * 1073741824.0, "B"),
        "bytes" => (n, "B"),
        _ => return None,
    })
}

/// Every number-and-unit pair of a header, in the base unit.
fn quantities(text: &str) -> Vec<(f64, &'static str)> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_alphanumeric()) {
            let mut j = i;
            while j < chars.len()
                && (chars[j].is_ascii_digit() || chars[j] == '.' || chars[j] == ',')
            {
                j += 1;
            }
            let num: String = chars[i..j]
                .iter()
                .filter(|c| **c != ',')
                .collect::<String>()
                .trim_end_matches('.')
                .to_string();
            let mut k = j;
            while k < chars.len() && (chars[k] == ' ' || chars[k] == '\u{202f}') {
                k += 1;
            }
            let mut u = String::new();
            while k < chars.len() && (chars[k].is_alphabetic() || chars[k] == 'µ') {
                u.push(chars[k]);
                k += 1;
            }
            if let (Ok(n), Some(q)) = (num.parse::<f64>(), to_base(num.parse().unwrap_or(0.0), &u))
            {
                let _ = n;
                out.push(q);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// A rate budget (`per_s`): the number is followed by a rate word.
fn has_rate(text: &str, n: f64) -> bool {
    let want = format!("{n}");
    text.match_indices(&want).any(|(i, _)| {
        let after = &text[i + want.len()..];
        let after: String = after.chars().take(40).collect();
        after.contains("per second") || after.contains("/s") || after.contains("a second")
    })
}

/// Every judged row's `limit` and `unit` appear in its bench's header comment, so a changed budget
/// in a bench fails until the set file is changed too.
#[test]
fn bench_set_budgets_match_the_bench_sources() {
    assert!(!rows().is_empty(), "the set file has no rows");
    for r in rows() {
        match r.direction.as_str() {
            "record" => {
                assert_eq!(
                    r.limit, "-",
                    "{}/{}: a record row has no limit",
                    r.crate_, r.bench
                );
                continue;
            }
            "le" | "ge" => {}
            d => panic!("{}/{}: direction {d}", r.crate_, r.bench),
        }
        let text = header(&r.crate_, &r.bench);
        let limit: f64 = r.limit.parse().unwrap_or_else(|_| {
            panic!(
                "{}/{}: limit `{}` is not a number",
                r.crate_, r.bench, r.limit
            )
        });
        let found = if r.unit == "per_s" {
            has_rate(&text, limit)
        } else {
            let (want, base) = to_base(limit, &r.unit).unwrap_or_else(|| panic!("unit {}", r.unit));
            quantities(&text)
                .iter()
                .any(|(v, b)| *b == base && (v - want).abs() <= want * 1e-9)
        };
        assert!(
            found,
            "{}/{}: the header does not state {} {}",
            r.crate_, r.bench, r.limit, r.unit
        );
    }
}

/// The text of a shell function: from `name() {` to the closing `}` at the start of a line.
fn shell_function(script: &str, name: &str) -> String {
    let start = script
        .find(&format!("\n{name}() {{"))
        .unwrap_or_else(|| panic!("no function {name}"));
    let body = &script[start + 1..];
    let end = body.find("\n}\n").expect("the function's end");
    body[..end].to_string()
}

/// The lines of a function that are code (comments dropped).
fn code(body: &str) -> String {
    body.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Runs `scripts/bench-x86.sh selftest` and returns its output when it passes.
#[cfg(unix)]
fn x86_selftest() -> Option<String> {
    let out = match sigillr_testkit::tool::run_tool(
        std::process::Command::new("bash")
            .arg("scripts/bench-x86.sh")
            .arg("selftest")
            .current_dir(repo_root()),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    ) {
        Ok(out) => out,
        Err(e) => {
            println!("bench_x86 selftest: skipped, no bash: {e}");
            return None;
        }
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "selftest failed:\n{text}");
    Some(text)
}

/// R-2. The script's `selftest` runs canned logs and fake executables through `run` and `table`,
/// with no build, and ends in `selftest: ok`.
#[cfg(unix)]
#[test]
fn bench_x86_script_selftest_passes() {
    if let Some(text) = x86_selftest() {
        assert!(text.contains("selftest: ok"), "{text}");
    }
}

/// R-4. Every figure of the table names its processor, commit, date and database.
#[cfg(unix)]
#[test]
fn bench_figures_name_processor_commit_and_date() {
    if let Some(text) = x86_selftest() {
        assert!(
            text.contains("every figure names arch, rev, date and pg"),
            "{text}"
        );
    }
}

/// R-5. A canned miss is listed under "Misses" with the item that owns it.
#[cfg(unix)]
#[test]
fn bench_results_table_lists_each_miss_with_its_item() {
    if let Some(text) = x86_selftest() {
        assert!(
            text.contains("each miss is listed with its owner"),
            "{text}"
        );
    }
}

/// R-2, R-6. `run` and the steps it calls compile nothing and take no lock: no `sbuild`, `heavy`
/// command, `cargo` or `docker` in them, `nice -n 19` and `timeout` on the measurement; `sbuild`
/// appears in `build` only.
#[test]
fn bench_x86_script_runs_outside_the_lock() {
    let script = read("scripts/bench-x86.sh");
    let run = code(&shell_function(&script, "run_one"));
    for bad in ["sbuild", "heavy ", "cargo", "docker"] {
        assert!(!run.contains(bad), "run_one has `{bad}`");
    }
    // with_timeout: timeout(1), or a stand-in where coreutils is missing (macOS, DEF-051)
    assert!(
        run.contains("with_timeout \"$limit\"") && run.contains("nice -n 19 \"$exe\""),
        "run_one measures without a time limit and `nice -n 19`"
    );
    // The step before it only reads the lock's status.
    let wait = code(&shell_function(&script, "wait_for_compile_slot"));
    assert!(wait.contains("heavy --status"));
    for bad in ["sbuild", "cargo", "docker", "heavy compile", "heavy excl"] {
        assert!(!wait.contains(bad), "wait_for_compile_slot has `{bad}`");
    }
    let build = code(&shell_function(&script, "step_build"));
    assert!(build.contains("sbuild \"$full\" cargo bench --no-run --locked"));
    for f in [
        "step_run",
        "step_fill",
        "step_table",
        "step_clean",
        "step_selftest",
    ] {
        let body = code(&shell_function(&script, f));
        for bad in ["sbuild", "cargo ", "docker"] {
            assert!(!body.contains(bad), "{f} has `{bad}`");
        }
    }
    // The set the run reads is the one file; nothing is hard-coded per bench.
    assert!(script.contains("deploy/measure/bench-set.txt"));
}

/// R-3. The arm64 image is built from every crate the set names: the `-p` list of
/// `bench-arm64.sh` is the set's crates, each crate with a bench is in it, and the script reads the
/// set file rather than a list of its own.
#[cfg(unix)]
#[test]
fn bench_image_holds_every_bench_of_the_set() {
    let script = read("scripts/bench-arm64.sh");
    assert!(script.contains("deploy/measure/bench-set.txt"));
    assert!(
        !script.contains("-p sigillr-store -p sigillr-index"),
        "bench-arm64.sh keeps a fixed crate list"
    );
    assert!(script.contains("$BENCH_PKGS"));
    let out = match sigillr_testkit::tool::run_tool(
        std::process::Command::new("bash")
            .arg("scripts/bench-arm64.sh")
            .arg("--packages")
            .current_dir(repo_root()),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    ) {
        Ok(out) => out,
        Err(e) => {
            println!("bench_image_holds_every_bench_of_the_set: skipped, no bash: {e}");
            return;
        }
    };
    assert!(out.status.success(), "--packages failed");
    let listed: BTreeSet<String> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter(|w| *w != "-p")
        .map(str::to_string)
        .collect();
    let with_benches: BTreeSet<String> = bench_files().into_iter().map(|(c, _)| c).collect();
    assert_eq!(
        listed, with_benches,
        "the image's crates are the crates with a bench"
    );
}

/// DEF-044 T9 (R-2, peak memory): the service image fixes glibc's mmap threshold, and the bench
/// image carries the service image's environment, so the benches
/// measure memory as the service runs.
#[test]
fn bench_image_runs_with_the_service_images_environment() {
    let dockerfile = read("Dockerfile");
    let runtime = dockerfile
        .split_once(" AS runtime")
        .map(|(_, r)| r)
        .expect("a runtime stage");
    let env: String = runtime
        .lines()
        .skip_while(|l| !l.starts_with("ENV "))
        .take_while(|l| !l.starts_with("USER "))
        .collect();
    assert!(
        env.contains("MALLOC_MMAP_THRESHOLD_=131072") && !env.contains("MALLOC_ARENA_MAX"),
        "the runtime stage fixes the mmap threshold and leaves the arenas to glibc: {env}"
    );
    let script = read("scripts/bench-arm64.sh");
    assert!(
        script.contains(
            r#"RUNTIME_ENV="$(sed -n '/ AS runtime$/,$ { /^ENV /{ :a; /\\$/{ N; ba }; p } }' Dockerfile)""#
        ),
        "the bench script reads the runtime stage's ENV instruction, continuation lines included"
    );
    assert!(
        script.contains("FROM $BASE\n$RUNTIME_ENV\n"),
        "the bench image sets them"
    );
}

/// DEF-044 R-3. Every fixture folder a bench reads through `env!("CARGO_MANIFEST_DIR")` is copied
/// into the arm64 bench image, at the path the bench was compiled to read
/// (`/src/crates/<crate>/<relative path>`), so the login, sigstore and revocation benches run on
/// the cluster.
#[test]
fn bench_image_holds_the_fixtures_its_benches_read() {
    let script = read("scripts/bench-arm64.sh");
    assert!(
        script.contains("COPY --from=fixtures . /src/"),
        "the image copies the fixture tree to /src"
    );
    let mut read_by_benches = BTreeSet::new();
    for (crate_, bench) in bench_files() {
        let text = read(&format!("crates/{crate_}/benches/{bench}.rs"));
        if !text.contains("CARGO_MANIFEST_DIR") {
            continue;
        }
        for part in text.split("\"../sigillr/tests/all/fixtures/").skip(1) {
            let dir = part.split('"').next().unwrap_or_default().to_owned();
            read_by_benches.insert(dir);
        }
    }
    assert!(
        ["pki", "sigstore"]
            .iter()
            .all(|d| read_by_benches.contains(*d)),
        "the login, sigstore and revocation benches read pki and sigstore: {read_by_benches:?}"
    );
    for dir in &read_by_benches {
        assert!(
            repo_root()
                .join("crates/sigillr/tests/all/fixtures")
                .join(dir)
                .is_dir(),
            "fixtures/{dir} exists"
        );
        assert!(
            script.contains("for dir in pki sigstore")
                && ["pki", "sigstore"].contains(&dir.as_str()),
            "bench-arm64.sh copies fixtures/{dir} into the image"
        );
    }
    // the `..` of `<crate>/../sigillr` resolves only through an existing directory
    assert!(script.contains("mkdir -p \"$FIXTURES/crates/$crate\""));
}

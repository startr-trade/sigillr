//! `make ci` and the CI workflows agree, and every action is pinned (FEAT-006).

use sigillr_archtest::{read, repo_root};
use std::process::Command;

/// The targets `$(MAKE) … <target>` in the `ci:` recipe, in order, without the conditional `no-c`.
fn make_ci_targets() -> Vec<String> {
    let makefile = read("Makefile");
    let mut lines = makefile.lines().skip_while(|l| !l.starts_with("ci:"));
    lines.next();
    lines
        .take_while(|l| l.starts_with('\t'))
        .filter_map(|l| {
            let t = l.trim_start_matches(['\t', '@']);
            let rest = t.strip_prefix("$(MAKE)")?;
            let target = rest.split_whitespace().last()?;
            Some(target.to_string())
        })
        .collect()
}

/// The `make <target>` run steps of the job `job` in ci.yml, in order.
fn workflow_make_steps(text: &str, job: &str) -> Vec<String> {
    let head = format!("  {job}:");
    let mut in_job = false;
    let mut out = Vec::new();
    for l in text.lines() {
        if l == head {
            in_job = true;
            continue;
        }
        if in_job {
            let top = l.starts_with("  ") && !l.starts_with("   ") && !l.trim().is_empty();
            if top || (!l.starts_with(' ') && !l.is_empty()) {
                break;
            }
            if let Some(t) = l.trim().strip_prefix("run: make ") {
                out.push(t.trim().to_string());
            }
        }
    }
    out
}

/// R-1. The ordered `make ci` steps equal the ordered `run: make <target>` steps of ci.yml
/// (`lint`, `test`, `integration`, then `observability`, FTR-007 decision Q-1; MNT-007: the Linux
/// `test` job runs `test-archive` before `test`, and `test-other` is not part of the mirror), except
/// `actionlint`, which `lint` runs in CI and `make lint` does not need.
#[test]
fn make_ci_matches_ci_workflow_steps() {
    let ci = read(".github/workflows/ci.yml");
    let mut steps = workflow_make_steps(&ci, "lint");
    steps.extend(workflow_make_steps(&ci, "test"));
    steps.extend(workflow_make_steps(&ci, "integration"));
    steps.extend(workflow_make_steps(&ci, "observability"));
    steps.retain(|s| s != "actionlint");
    assert_eq!(
        make_ci_targets(),
        steps,
        "`make ci` and ci.yml run different steps"
    );
}

/// MNT-007 R-1. The Makefile builds the test programs once, in one archive without and one with
/// `sigillr/test-hooks`, and `test`, `test-pg` and `obs-check` run from an archive when it exists.
/// The workflow half: the Linux `test` job runs `make test-archive` before `make test` and uploads
/// `test-archives`.
#[test]
fn ci_builds_test_archives_once() {
    let makefile = read("Makefile");
    let recipe = |target: &str| -> String {
        makefile
            .lines()
            .skip_while(|l| !l.starts_with(&format!("{target}:")))
            .skip(1)
            .take_while(|l| {
                l.starts_with('\t')
                    || l.starts_with("ifeq")
                    || l.starts_with("else")
                    || l.starts_with("endif")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let archive = recipe("test-archive");
    let archives: Vec<&str> = archive
        .lines()
        .filter(|l| l.contains("cargo nextest archive"))
        .collect();
    assert_eq!(
        archives.len(),
        2,
        "test-archive runs cargo nextest archive twice"
    );
    assert_eq!(
        archives
            .iter()
            .filter(|l| l.contains("--features sigillr/test-hooks"))
            .count(),
        1,
        "exactly one of the two archives has sigillr/test-hooks"
    );
    assert!(archive.contains("--archive-file $(PLAIN_ARCHIVE)"));
    assert!(archive.contains("--archive-file $(HOOKS_ARCHIVE)"));
    assert!(
        archive.contains("pwd > target/nextest/built-at.txt"),
        "test-archive records the checkout path in target/nextest/built-at.txt"
    );
    assert!(makefile.contains("PLAIN_ARCHIVE ?= target/nextest/plain.tar.zst"));
    assert!(makefile.contains("HOOKS_ARCHIVE ?= target/nextest/hooks.tar.zst"));
    for (target, which) in [
        ("test", "PLAIN_ARCHIVE"),
        ("test-pg", "HOOKS_ARCHIVE"),
        ("obs-check", "PLAIN_ARCHIVE"),
    ] {
        let r = recipe(target);
        assert!(
            r.contains(&format!("--archive-file $({which})")) && r.contains("--workspace-remap ."),
            "`make {target}` runs from $({which}) with --workspace-remap ."
        );
    }
    let phony = makefile
        .lines()
        .find(|l| l.starts_with(".PHONY:"))
        .expect("a .PHONY line");
    assert!(phony.split_whitespace().any(|w| w == "test-archive"));
    let ci = read(".github/workflows/ci.yml");
    let job = job_lines(&ci, "test");
    let pos = |needle: &str| job.iter().position(|l| l.trim() == needle);
    let (build, test) = (pos("run: make test-archive"), pos("run: make test"));
    assert!(
        matches!((build, test), (Some(b), Some(t)) if b < t),
        "the test job runs `make test-archive` before `make test`"
    );
    assert!(
        job.iter().any(|l| l.trim() == "name: test-archives"),
        "the test job uploads `test-archives`"
    );
    assert_eq!(
        make_ci_targets()
            .iter()
            .filter(|t| matches!(t.as_str(), "test-archive" | "test"))
            .cloned()
            .collect::<Vec<_>>(),
        ["test-archive", "test"],
        "`make ci` builds the archives before it tests"
    );
}

/// R-3. Every `uses:` that is not local is pinned to a full commit SHA, with a version comment.
#[test]
fn archtest_actions_pinned_to_sha() {
    let dir = repo_root().join(".github/workflows");
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).expect("workflows dir") {
        let p = e.expect("entry").path();
        if p.extension().is_none_or(|x| x != "yml") {
            continue;
        }
        let name = p.file_name().expect("name").to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&p).expect("workflow");
        for l in text.lines() {
            let t = l.trim().trim_start_matches("- ");
            let Some(v) = t.strip_prefix("uses:") else {
                continue;
            };
            let v = v.trim();
            if v.starts_with("./") {
                continue;
            }
            seen += 1;
            let (spec, comment) = match v.split_once(" # ") {
                Some((s, c)) => (s, Some(c)),
                None => (v, None),
            };
            let ok = spec.split_once('@').is_some_and(|(repo, sha)| {
                !repo.is_empty()
                    && repo.contains('/')
                    && repo
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "._/-".contains(c))
                    && sha.len() == 40
                    && sha.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
            });
            assert!(ok, "{name}: `uses: {v}` is not pinned to a 40-hex SHA");
            if let Some(c) = comment {
                assert!(c.starts_with('v'), "{name}: version comment `{c}` lacks v");
            }
        }
    }
    assert!(seen > 0, "no `uses:` found in the workflows");
}

/// DEF-066 R-1. Every `taiki-e/install-action` pin is at v2.90.19 or later, the first version
/// that unpacks with 7z on a runner without unzip (the windows-2025 runner since 2026-12).
#[test]
fn install_action_unpacks_without_unzip() {
    const MIN: (u32, u32, u32) = (2, 90, 19);
    let dir = repo_root().join(".github/workflows");
    let mut seen = 0;
    let mut bad = vec![];
    for e in std::fs::read_dir(&dir).expect("workflows dir") {
        let p = e.expect("entry").path();
        if p.extension().is_none_or(|x| x != "yml") {
            continue;
        }
        let name = p.file_name().expect("name").to_string_lossy().into_owned();
        let text = std::fs::read_to_string(&p).expect("workflow");
        for (i, l) in text.lines().enumerate() {
            let t = l.trim().trim_start_matches("- ");
            let Some(v) = t.strip_prefix("uses:") else {
                continue;
            };
            let v = v.trim();
            if !v.starts_with("taiki-e/install-action@") {
                continue;
            }
            seen += 1;
            let version = v.split_once(" # v").and_then(|(_, c)| {
                let mut n = c.trim().splitn(3, '.').map(|x| x.parse::<u32>().ok());
                Some((n.next()??, n.next()??, n.next()??))
            });
            if version.is_none_or(|ver| ver < MIN) {
                bad.push(format!("{name}:{} {v}", i + 1));
            }
        }
    }
    assert!(
        seen > 0,
        "no taiki-e/install-action pin found in the workflows"
    );
    assert!(
        bad.is_empty(),
        "install-action pins below v2.90.19 fail on runners without unzip:\n{}",
        bad.join("\n")
    );
}

/// DEF-067 R-1. The test-other job's `install actionlint` step defines an `unzip` that extracts
/// with Windows' own tar before it runs actionlint's download script, which calls unzip on
/// Windows; the windows-2025 runner has no unzip.
#[test]
fn windows_actionlint_installs_without_unzip() {
    let ci = read(".github/workflows/ci.yml");
    let job = ci
        .split_once("\n  test-other:")
        .map(|(_, rest)| rest.split("\n  test-arm64:").next().unwrap_or(rest))
        .expect("ci.yml has a test-other job");
    let step = job
        .split_once("- name: install actionlint")
        .map(|(_, rest)| rest.split("\n      - ").next().unwrap_or(rest))
        .expect("test-other has an install actionlint step");
    let script = step
        .find("download-actionlint.bash")
        .expect("the step runs actionlint's download script");
    for needle in ["export -f unzip", "System32/tar.exe"] {
        let at = step
            .find(needle)
            .unwrap_or_else(|| panic!("test-other's install actionlint step lacks `{needle}`"));
        assert!(
            at < script,
            "`{needle}` must come before the download script"
        );
    }
}

/// R-3. actionlint passes over the workflows. Install: download the linux_amd64 tarball of the
/// latest release from github.com/rhysd/actionlint, verify it against the release's checksums
/// file, and put `actionlint` on PATH (or set `$ACTIONLINT`).
#[test]
fn actionlint_passes() {
    let bin = std::env::var("ACTIONLINT").unwrap_or_else(|_| "actionlint".into());
    // The workflow files are named, so the check does not depend on where the git repository's
    // root is (the tool's folder, or a folder above it).
    let mut workflows: Vec<std::path::PathBuf> =
        std::fs::read_dir(repo_root().join(".github/workflows"))
            .expect("workflows dir")
            .map(|e| e.expect("entry").path())
            .filter(|p| p.extension().is_some_and(|x| x == "yml" || x == "yaml"))
            .collect();
    workflows.sort();
    assert!(!workflows.is_empty(), "no workflow files found");
    let out = sigillr_testkit::tool::run_tool(
        Command::new(&bin).current_dir(repo_root()).args(&workflows),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .unwrap_or_else(|e| {
        panic!(
            "cannot run `{bin}`: {e}. Install it from the rhysd/actionlint release tarball \
                 (verify the checksums file) into ~/.local/bin, or set ACTIONLINT"
        )
    });
    assert!(
        out.status.success(),
        "actionlint failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// DEF-009 R-1. codeql.yml is one job `sast`, run on every push to main (no path filter, so a docs
/// commit at the release tip gets its own run) and on demand, with no `release/**` trigger, whose
/// analyze step has `category: sast`.
#[test]
fn codeql_runs_on_every_push_to_main() {
    let text = read(".github/workflows/codeql.yml");
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    for needle in [
        "sast:",
        "workflow_dispatch:",
        "push:",
        "branches: [main]",
        "category: sast",
        "languages: rust",
    ] {
        assert!(lines.contains(&needle), "codeql.yml lacks `{needle}`");
    }
    assert!(
        !lines
            .iter()
            .any(|l| !l.starts_with('#') && l.contains("release/**")),
        "codeql.yml still triggers on release/**"
    );
    assert!(
        !lines.iter().any(|l| l.starts_with("paths")),
        "codeql.yml filters by path"
    );
    let jobs = text.lines().skip_while(|l| *l != "jobs:").skip(1);
    let names: Vec<&str> = jobs
        .filter(|l| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':'))
        .collect();
    assert_eq!(
        names,
        ["  sast:"],
        "codeql.yml must hold exactly the job sast"
    );
}

/// DEF-009 R-2. codeql.yml has a schedule of one cron of five fields, run on one weekday.
#[test]
fn codeql_runs_weekly() {
    let text = read(".github/workflows/codeql.yml");
    assert!(
        text.lines().any(|l| l.trim() == "schedule:"),
        "no schedule:"
    );
    let crons: Vec<&str> = text
        .lines()
        .filter_map(|l| l.trim().strip_prefix("- cron:"))
        .map(|c| c.trim().trim_matches('"'))
        .collect();
    assert_eq!(crons.len(), 1, "{crons:?}");
    let fields: Vec<&str> = crons[0].split_whitespace().collect();
    assert_eq!(fields.len(), 5, "{crons:?}");
    assert!(
        fields[4].len() == 1 && fields[4].chars().all(|c| c.is_ascii_digit()),
        "the weekday field must be a single day: {}",
        fields[4]
    );
}

/// DEF-001 R-1. The test job installs the tools its archtests run (actionlint, cargo-deny) before
/// `make test`: cargo-deny through install-action, actionlint through its pinned download script.
#[test]
fn ci_test_job_installs_actionlint_and_cargo_deny() {
    let text = read(".github/workflows/ci.yml");
    let lines: Vec<&str> = text.lines().collect();
    let start = lines
        .iter()
        .position(|l| *l == "  test:")
        .expect("ci.yml has a test job");
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':'))
        .map_or(lines.len(), |i| start + 1 + i);
    let job = &lines[start..end];
    let make_test = job
        .iter()
        .position(|l| l.trim() == "run: make test")
        .expect("the test job runs make test");
    let before = &job[..make_test];
    let deny = before.iter().any(|l| {
        let t = l.trim();
        t.starts_with("tool:") && t.contains("cargo-deny")
    });
    // install-action cannot install actionlint (run 45000700624): it must come from the
    // commit-pinned download script, as in the lint job, and never from install-action.
    let actionlint_by_install_action = before.iter().any(|l| {
        let t = l.trim();
        t.starts_with("tool:") && t.contains("actionlint")
    });
    let actionlint_by_script = before
        .iter()
        .any(|l| l.contains("scripts/download-actionlint.bash"));
    assert!(
        deny,
        "ci.yml's test job must install cargo-deny before `make test`"
    );
    assert!(
        actionlint_by_script && !actionlint_by_install_action,
        "ci.yml's test job must install actionlint with the pinned download script before `make test`"
    );
}

/// The lines of the job `job` (its `  job:` header up to the next top-level job) in `text`.
fn job_lines<'a>(text: &'a str, job: &str) -> Vec<&'a str> {
    let head = format!("  {job}:");
    let lines: Vec<&str> = text.lines().collect();
    let Some(start) = lines.iter().position(|l| *l == head) else {
        return Vec::new();
    };
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.starts_with("  ") && !l.starts_with("   ") && l.trim_end().ends_with(':'))
        .map_or(lines.len(), |i| start + 1 + i);
    lines[start..end].to_vec()
}

/// DEF-005 R-1. no-c.yml's push trigger is limited to main (a tag push ignores `paths`), the release
/// runs no `make no-c` of its own, and its `ci-green` job reads the newest no-c.yml result instead.
#[test]
fn no_c_runs_once_per_dependency_change() {
    let no_c = read(".github/workflows/no-c.yml");
    let push: Vec<&str> = no_c
        .lines()
        .skip_while(|l| l.trim() != "push:")
        .skip(1)
        .take_while(|l| l.starts_with("    "))
        .map(str::trim)
        .collect();
    assert!(
        push.contains(&"branches: [main]"),
        "no-c.yml's push trigger must be limited to `branches: [main]`"
    );
    let release = read(".github/workflows/release.yml");
    assert!(
        !release.lines().any(|l| l.trim() == "run: make no-c"),
        "release.yml must not run make no-c again; it reads no-c.yml's result"
    );
    let ci_green = job_lines(&release, "ci-green");
    assert!(
        ci_green
            .iter()
            .any(|l| l.contains("workflows/no-c.yml/runs") && l.contains("branch=main")),
        "release.yml's ci-green must check the newest no-c.yml run on main"
    );
}

/// DEF-005 R-2. When neither BASE nor the fallback resolves, `make ci` runs the no-C build rather
/// than skipping it (`make -n` prints the recursive targets' commands without running them).
#[test]
fn make_ci_runs_no_c_without_base() {
    let out = sigillr_testkit::tool::run_tool(
        Command::new("make").current_dir(repo_root()).args([
            "-n",
            "ci",
            "BASE=refs/heads/does-not-exist",
            "BASE_FALLBACK=refs/heads/does-not-exist-either",
            "HEAVY=",
        ]),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .expect("run make");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("CC=/bin/false"),
        "make ci skipped the no-C build without a base:\n{text}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// FTR-007 R-4. ci.yml has a top-level job `observability`, run on every CI run (no `if:`), with
/// a `timeout-minutes` of 30 or less, a `docker pull` of exactly the otel-lgtm digest the harness
/// pins, and a `run: make obs-check` step; the Makefile's `obs-check:` target runs the
/// `observability` test binary.
#[test]
fn ci_runs_observability_check() {
    let ci = read(".github/workflows/ci.yml");
    let job = job_lines(&ci, "observability");
    assert!(
        !job.is_empty(),
        "ci.yml has no top-level job `observability`"
    );
    let field = |name: &str| {
        job.iter()
            .find_map(|l| l.strip_prefix(&format!("    {name}:")))
            .map(str::trim)
    };
    assert!(
        field("if").is_none(),
        "the observability job must not be conditional"
    );
    let timeout: u32 = field("timeout-minutes")
        .expect("the observability job has a timeout-minutes")
        .parse()
        .expect("timeout-minutes is a number");
    assert!(
        timeout <= 30,
        "the observability job's timeout is {timeout} > 30 minutes"
    );
    let harness = read("crates/sigillr/tests/all/obs/lgtm.rs");
    let image = harness
        .split('"')
        .find(|s| s.starts_with("grafana/otel-lgtm@sha256:"))
        .expect("the harness pins otel-lgtm by digest");
    assert!(
        job.iter()
            .any(|l| l.trim() == format!("run: docker pull {image}")),
        "the observability job must pull {image}"
    );
    assert!(
        job.iter().any(|l| l.trim() == "run: make obs-check"),
        "the observability job must run make obs-check"
    );
    let makefile = read("Makefile");
    let recipe: Vec<&str> = makefile
        .lines()
        .skip_while(|l| !l.starts_with("obs-check:"))
        .skip(1)
        .take_while(|l| {
            l.starts_with('\t')
                || l.starts_with("ifeq")
                || l.starts_with("else")
                || l.starts_with("endif")
        })
        .collect();
    assert!(
        recipe
            .iter()
            .any(|l| l.contains("--test all") && l.contains("observability::")),
        "the Makefile's obs-check target must run the observability tests of --test all"
    );
}

/// The digits right after each `needle` in `lines`, as numbers.
fn majors_after(lines: &[&str], needle: &str) -> Vec<u32> {
    let mut out = Vec::new();
    for l in lines {
        let mut rest = *l;
        while let Some(i) = rest.find(needle) {
            rest = &rest[i + needle.len()..];
            let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse() {
                out.push(n);
            }
        }
    }
    out
}

/// The major version of the `postgres:<major>…` service image of the job `job` in ci.yml.
fn service_postgres_major(text: &str, job: &str) -> Option<u32> {
    let lines: Vec<&str> = job_lines(text, job)
        .into_iter()
        .filter(|l| l.trim_start().starts_with("image:"))
        .collect();
    majors_after(&lines, "image: postgres:").first().copied()
}

/// The major versions of every `postgresql-client-<major>` the job `job` installs.
fn installed_pg_client_majors(text: &str, job: &str) -> Vec<u32> {
    let lines: Vec<&str> = job_lines(text, job)
        .into_iter()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("apt-get install"))
        .collect();
    majors_after(&lines, "postgresql-client-")
}

/// DEF-018 R-1. The integration job's PostgreSQL client tools have the major version of its
/// PostgreSQL service, are first on the path, and are installed before `make test-pg`:
/// `pg_dump` refuses a server newer than itself. FTR-023: the same for `test-arm64`, and where the
/// PGDG script is missing, both install `postgresql-common` and then run it.
#[test]
fn integration_job_installs_pg_client_of_service_major() {
    let ci = read(".github/workflows/ci.yml");
    for name in ["integration", "test-arm64"] {
        let service = service_postgres_major(&ci, name)
            .unwrap_or_else(|| panic!("ci.yml's {name} job has a postgres:<major> service image"));
        let job = job_lines(&ci, name);
        let pos = |needle: &str| {
            job.iter()
                .position(|l| !l.trim_start().starts_with('#') && l.contains(needle))
        };
        let path = pos(&format!(
            "echo /usr/lib/postgresql/{service}/bin >> \"$GITHUB_PATH\""
        ))
        .expect("the client's folder is added to $GITHUB_PATH");
        let install = pos(&format!("postgresql-client-{service}"))
            .unwrap_or_else(|| panic!("{name} installs postgresql-client-{service}"));
        let tests = pos("run: make test-pg").expect("the make test-pg step");
        assert!(
            install < path && path < tests,
            "{name}: the client is installed and put on the path before `make test-pg`"
        );
        let common = pos("apt-get install -y --no-install-recommends postgresql-common")
            .unwrap_or_else(|| {
                panic!("{name} installs postgresql-common when the script is missing")
            });
        let script = job
            .iter()
            .position(|l| {
                l.trim() == "sudo /usr/share/postgresql-common/pgdg/apt.postgresql.org.sh -y"
            })
            .unwrap_or_else(|| panic!("{name} runs the PGDG script"));
        assert!(
            common < script && script < install,
            "{name}: postgresql-common, then the PGDG script, then the client"
        );
    }
    let service = service_postgres_major(&ci, "integration").expect("a service");
    for name in ["integration", "test-arm64"] {
        let clients: Vec<u32> = job_lines(&ci, name)
            .into_iter()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains("apt-get install"))
            .flat_map(|l| majors_after(&[l], "postgresql-client-"))
            .collect();
        assert_eq!(
            clients,
            vec![service],
            "the {name} job must install exactly one postgresql-client, of the service's major version"
        );
    }

    // The helpers read the versions, not the surrounding text.
    let sample = "jobs:\n  integration:\n    services:\n      postgres:\n        image: postgres:18-alpine@sha256:00\n    steps:\n      - run: sudo apt-get install -y postgresql-client-17\n";
    assert_eq!(service_postgres_major(sample, "integration"), Some(18));
    assert_eq!(installed_pg_client_majors(sample, "integration"), vec![17]);
}

/// MNT-007 R-1. `integration` and `observability` compile nothing: they download `test-archives`,
/// run the path check, build or run no test without `--archive-file`, keep no rust-cache step, and run
/// only the `make` step the mirror lists.
#[test]
fn ci_downstream_jobs_compile_nothing() {
    let ci = read(".github/workflows/ci.yml");
    for (job, make) in [
        ("integration", "run: make test-pg"),
        ("observability", "run: make obs-check"),
    ] {
        let lines = job_lines(&ci, job);
        assert!(!lines.is_empty(), "ci.yml has a job `{job}`");
        let live: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        let has = |needle: &str| live.iter().any(|l| l.contains(needle));
        assert!(
            has("actions/download-artifact@"),
            "{job} downloads an artifact"
        );
        assert!(
            has("name: test-archives"),
            "{job} downloads `test-archives`"
        );
        assert!(
            has("name: the archive was built at this path"),
            "{job} runs the path check"
        );
        for banned in [
            "cargo build",
            "cargo test",
            "cargo check",
            "cargo clippy",
            "Swatinem/rust-cache",
        ] {
            assert!(!has(banned), "{job} must not contain `{banned}`");
        }
        for l in live.iter().filter(|l| l.contains("cargo nextest run")) {
            assert!(l.contains("--archive-file"), "{job}: `{l}` runs no archive");
        }
        let makes: Vec<&str> = live
            .iter()
            .map(|l| l.trim())
            .filter(|l| l.starts_with("run: make "))
            .collect();
        assert_eq!(makes, [make], "{job} runs only the step the mirror lists");
    }
}

/// MNT-007 R-1. `test-archive` writes the path it was built at and both downstream jobs compare it
/// with `$PWD`, showing both paths when they differ.
#[test]
fn ci_archive_paths_match_between_jobs() {
    let makefile = read("Makefile");
    assert!(
        makefile.contains("pwd > target/nextest/built-at.txt"),
        "test-archive writes target/nextest/built-at.txt"
    );
    let ci = read(".github/workflows/ci.yml");
    for job in ["integration", "observability"] {
        let text = job_lines(&ci, job).join("\n");
        assert!(
            text.contains("cat target/nextest/built-at.txt")
                && text.contains("test \"$built\" = \"$PWD\""),
            "{job} compares built-at.txt with $PWD"
        );
        assert!(
            text.contains("echo \"built at $built, running at $PWD\""),
            "{job} prints both paths"
        );
    }
}

/// MNT-007 R-2. `integration` and `observability` need only the Linux tests: `test` is one ubuntu
/// job without a matrix, and the macOS and Windows tests are `test-other`, which neither needs.
#[test]
fn integration_and_observability_need_only_the_linux_tests() {
    let ci = read(".github/workflows/ci.yml");
    let test = job_lines(&ci, "test");
    assert!(
        test.iter().any(|l| l.trim() == "runs-on: ubuntu-24.04"),
        "`test` runs on ubuntu-24.04"
    );
    assert!(
        !test.iter().any(|l| l.trim_start().starts_with("matrix:")),
        "`test` has no matrix"
    );
    let other = job_lines(&ci, "test-other");
    let text = other.join("\n");
    assert!(
        text.contains("macos-15") && text.contains("windows-2025") && !text.contains("ubuntu"),
        "`test-other` is the macOS and Windows matrix"
    );
    for job in ["integration", "observability"] {
        let needs: Vec<&str> = job_lines(&ci, job)
            .into_iter()
            .filter(|l| l.trim_start().starts_with("needs:"))
            .map(str::trim)
            .collect();
        assert_eq!(needs, ["needs: test"], "{job} needs only `test`");
    }
}

/// FTR-023 R-6. `test-arm64` runs the workspace tests and the PostgreSQL tests on an arm64 runner:
/// on `ubuntu-24.04-arm`, needing no other job, with the `integration` job's PostgreSQL service
/// image, it installs cargo-deny and actionlint before `make test`, and its `make` steps are
/// exactly `test-archive`, `test` and `test-pg`, in that order.
#[test]
fn ci_runs_tests_and_pg_tests_on_arm64() {
    let ci = read(".github/workflows/ci.yml");
    let job = job_lines(&ci, "test-arm64");
    assert!(!job.is_empty(), "ci.yml has a job `test-arm64`");
    let live: Vec<&str> = job
        .iter()
        .copied()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect();
    assert!(
        live.iter().any(|l| l.trim() == "runs-on: ubuntu-24.04-arm"),
        "test-arm64 runs on ubuntu-24.04-arm"
    );
    assert!(
        !live.iter().any(|l| l.trim_start().starts_with("needs:")),
        "test-arm64 needs no other job"
    );
    let image = |name: &str| -> String {
        job_lines(&ci, name)
            .into_iter()
            .find_map(|l| l.trim().strip_prefix("image: postgres:"))
            .unwrap_or_else(|| panic!("{name} has a postgres service"))
            .to_string()
    };
    assert_eq!(
        image("test-arm64"),
        image("integration"),
        "test-arm64 uses the integration job's PostgreSQL image"
    );
    assert_eq!(
        workflow_make_steps(&ci, "test-arm64"),
        ["test-archive", "test", "test-pg"],
        "test-arm64's make steps"
    );
    let make_test = live
        .iter()
        .position(|l| l.trim() == "run: make test")
        .expect("make test");
    let before = &live[..make_test];
    assert!(
        before
            .iter()
            .any(|l| l.trim().starts_with("tool:") && l.contains("cargo-deny")),
        "test-arm64 installs cargo-deny before make test"
    );
    assert!(
        before
            .iter()
            .any(|l| l.contains("scripts/download-actionlint.bash")),
        "test-arm64 installs actionlint before make test"
    );
}

/// The lines of no-c.yml's `no-c` job.
fn no_c_job() -> Vec<String> {
    job_lines(&read(".github/workflows/no-c.yml"), "no-c")
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// FTR-023 R-9. no-c.yml's job runs on x86_64 and on arm64: an `os` matrix of `ubuntu-24.04` and
/// `ubuntu-24.04-arm`, `runs-on: ${{ matrix.os }}`, and a `make no-c` step that no leg skips.
#[test]
fn no_c_runs_on_arm64() {
    let job = no_c_job();
    let trimmed: Vec<&str> = job.iter().map(|l| l.trim()).collect();
    assert!(
        trimmed.contains(&"os: [ubuntu-24.04, ubuntu-24.04-arm]"),
        "no-c has the os matrix [ubuntu-24.04, ubuntu-24.04-arm]"
    );
    assert!(trimmed.contains(&"fail-fast: false"));
    assert!(
        trimmed.contains(&"runs-on: ${{ matrix.os }}"),
        "no-c runs on the matrix os"
    );
    let step = trimmed
        .iter()
        .position(|l| *l == "- name: make no-c")
        .expect("a make no-c step");
    assert_eq!(trimmed.get(step + 1), Some(&"run: make no-c"));
    assert!(
        !trimmed.iter().any(|l| l.starts_with("if:")),
        "no leg of no-c skips the proof"
    );
}

/// FTR-023 R-9 (decided 2026-11-30: the arm64 proof runs once now, on main after this item, and then
/// nightly). no-c.yml runs on a push to main that changes it or the dependencies, on a nightly
/// schedule and on demand, and the arm64 leg is skipped on none of them.
#[test]
fn no_c_arm64_runs_nightly_and_on_demand() {
    let text = read(".github/workflows/no-c.yml");
    let on: Vec<&str> = text
        .lines()
        .skip_while(|l| *l != "on:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' '))
        .collect();
    let has = |needle: &str| on.iter().any(|l| l.trim() == needle);
    assert!(has("schedule:"), "no-c.yml runs on a schedule");
    let cron = on
        .iter()
        .find_map(|l| l.trim().strip_prefix("- cron: "))
        .expect("a cron line")
        .trim_matches('"');
    let fields: Vec<&str> = cron.split_whitespace().collect();
    assert!(
        fields.len() == 5 && fields[2..] == ["*", "*", "*"],
        "the schedule is daily: {cron}"
    );
    assert!(has("workflow_dispatch:"), "no-c.yml runs on demand");
    assert!(
        has("- .github/workflows/no-c.yml"),
        "a push that changes no-c.yml runs it, so this item's push runs the arm64 proof once"
    );
    let job = no_c_job().join("\n");
    assert!(job.contains("ubuntu-24.04-arm"), "no-c has an arm64 leg");
    assert!(
        !job.contains("github.event_name"),
        "no leg is chosen by the event: arm64 runs nightly and on demand too"
    );
}

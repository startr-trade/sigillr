//! The crates publish script stops on a refusal it does not wait out, waits on crates.io's limit,
//! checks the index afterwards and resumes (DEF-022). It runs against a stand-in `cargo`, `curl` and
//! `sleep` in a temporary folder: no network, no waiting.

use sigillr_archtest::read;

#[test]
fn guide_release_page_states_the_first_publish_wait() {
    let page = read("docs/guide/releases/README.md");
    assert!(
        page.contains("How a release is published"),
        "section missing"
    );
    assert!(page.contains("five"), "the five new crate names at once");
    assert!(page.contains("ten minutes"), "one every ten minutes");
    assert!(page.contains("re-run"), "how a stopped job resumes");
}

#[cfg(unix)]
mod script {
    use sigillr_archtest::repo_root;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ORDER: &str = "sigillr-model sigillr-telemetry sigillr-client";

    const CARGO: &str = r#"#!/bin/sh
D="$(dirname "$0")"
if [ "$1" = metadata ]; then cat "$D/meta.json"; exit 0; fi
echo "$*" >>"$D/calls"
case "$*" in *--dry-run*) exit 0 ;; esac
crate=""
prev=""
for a in "$@"; do [ "$prev" = -p ] && crate="$a"; prev="$a"; done
if [ "$1" = check ]; then
  f="$D/scn/check.$crate"
  if [ -f "$f" ]; then
    rc="$(head -n 1 "$f")"
    tail -n +2 "$f"
    exit "$rc"
  fi
  exit 0
fi
n=$(($(cat "$D/count.$crate" 2>/dev/null || echo 0) + 1))
echo "$n" >"$D/count.$crate"
f="$D/scn/$crate.$n"
[ -f "$f" ] || f="$D/scn/$crate.default"
if [ -f "$f" ]; then
  rc="$(head -n 1 "$f")"
  tail -n +2 "$f"
else
  rc=0
  echo "Uploaded $crate"
fi
if [ -f "$D/addafter.$crate" ] || { [ "$rc" = 0 ] && [ ! -f "$D/noadd.$crate" ]; }; then echo "$crate 0.2.0" >>"$D/index"; fi
exit "$rc"
"#;

    const CURL: &str = r#"#!/bin/sh
D="$(dirname "$0")"
out=""
prev=""
for a in "$@"; do [ "$prev" = -o ] && out="$a"; prev="$a"; url="$a"; done
crate="$(basename "$url")"
if [ -f "$D/curlcode" ]; then cat "$D/curlcode"; exit 0; fi
if grep -qx "$crate 0.2.0" "$D/index"; then
  echo "{\"name\":\"$crate\",\"vers\":\"0.2.0\"}" >"$out"
  printf 200
else
  printf 404
fi
"#;

    struct Run {
        dir: PathBuf,
        out: Output,
    }

    impl Run {
        fn stdout(&self) -> String {
            String::from_utf8_lossy(&self.out.stdout).into_owned()
        }
        fn calls(&self) -> Vec<String> {
            fs::read_to_string(self.dir.join("calls"))
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }
    }

    impl Drop for Run {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn write_exec(path: &Path, text: &str) {
        fs::write(path, text).expect("write stand-in");
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    /// A scratch folder named by the test, the process and a counter of the process.
    fn scratch_dir(name: &str) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("sigillr-publish-{name}-{}-{n}", std::process::id()))
    }

    /// `indexed`: crates the stand-in index holds at 0.2.0. `scenarios`: (file name, exit code, text).
    fn run(
        name: &str,
        mode: &str,
        indexed: &[&str],
        scenarios: &[(&str, i32, &str)],
        extra: &[(&str, &str)],
        files: &[(&str, &str)],
    ) -> Run {
        let dir = scratch_dir(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("scn")).expect("scratch dir");
        write_exec(&dir.join("cargo"), CARGO);
        write_exec(&dir.join("curl"), CURL);
        write_exec(&dir.join("sleep"), "#!/bin/sh\nexit 0\n");
        let packages: Vec<String> = ORDER
            .split_whitespace()
            .map(|c| format!("{{\"name\":\"{c}\",\"version\":\"0.2.0\"}}"))
            .collect();
        fs::write(
            dir.join("meta.json"),
            format!("{{\"packages\":[{}]}}", packages.join(",")),
        )
        .expect("meta");
        let index: String = indexed.iter().map(|c| format!("{c} 0.2.0\n")).collect();
        fs::write(dir.join("index"), index).expect("index");
        for (file, rc, text) in scenarios {
            fs::write(dir.join("scn").join(file), format!("{rc}\n{text}\n")).expect("scenario");
        }
        for f in files {
            fs::write(dir.join(f.0), f.1).expect("flag file");
        }
        let path = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("bash");
        cmd.arg("scripts/publish-crates.sh")
            .arg(mode)
            .current_dir(repo_root())
            .env("PATH", path)
            .env("PUBLISH_ORDER", ORDER)
            .env("CARGO", "cargo")
            .env("CURL", "curl");
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let out = sigillr_testkit::tool::run_tool(&mut cmd, sigillr_testkit::tool::TOOL_TIMEOUT)
            .expect("run the script");
        Run { dir, out }
    }

    #[test]
    fn publish_script_stops_on_a_refusal_it_does_not_wait_out() {
        let r = run(
            "refusal",
            "publish",
            &[],
            &[(
                "sigillr-telemetry.default",
                101,
                "error: failed to publish: 403 Forbidden",
            )],
            &[],
            &[],
        );
        assert!(!r.out.status.success(), "{}", r.stdout());
        assert!(!r.stdout().contains("sigillr-telemetry 0.2.0: published"));
        assert!(r.stdout().contains("failed; stopping here"));
        assert!(!r.calls().iter().any(|c| c.contains("sigillr-client")));
    }

    #[test]
    fn publish_script_waits_on_the_new_crate_limit_then_publishes() {
        let r = run(
            "limit",
            "publish",
            &[],
            &[(
                "sigillr-client.1",
                101,
                "429 Too Many Requests: too many new crates",
            )],
            &[],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        let n = r
            .calls()
            .iter()
            .filter(|c| c.contains("-p sigillr-client"))
            .count();
        assert_eq!(n, 2);
        assert_eq!(r.stdout().matches("waited").count(), 1);
    }

    #[test]
    fn publish_script_stops_when_the_limit_wait_runs_out() {
        let r = run(
            "limit-out",
            "publish",
            &[],
            &[(
                "sigillr-client.default",
                101,
                "429 Too Many Requests: too many new crates",
            )],
            &[("LIMIT_WAIT_MAX", "2")],
            &[],
        );
        assert!(!r.out.status.success(), "{}", r.stdout());
        let n = r
            .calls()
            .iter()
            .filter(|c| c.contains("-p sigillr-client"))
            .count();
        assert_eq!(n, 3);
    }

    #[test]
    fn publish_script_waits_for_an_unindexed_dependency() {
        let r = run(
            "unindexed",
            "publish",
            &[],
            &[(
                "sigillr-telemetry.1",
                101,
                "error: failed to select a version for the requirement",
            )],
            &[],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        let n = r
            .calls()
            .iter()
            .filter(|c| c.contains("-p sigillr-telemetry"))
            .count();
        assert_eq!(n, 2);
    }

    #[test]
    fn publish_script_fails_when_a_crate_is_missing_from_the_index_after_the_loop() {
        let r = run(
            "missing",
            "publish",
            &[],
            &[],
            &[("VERIFY_WAIT_MAX", "2")],
            &[("noadd.sigillr-telemetry", "")],
        );
        assert!(!r.out.status.success(), "{}", r.stdout());
        assert!(
            r.stdout()
                .contains("sigillr-telemetry 0.2.0 is not on crates.io")
        );
    }

    #[test]
    fn publish_script_reads_an_unreadable_index_as_an_error() {
        let r = run(
            "unreadable",
            "publish",
            &[],
            &[],
            &[],
            &[("curlcode", "503")],
        );
        assert!(!r.out.status.success());
        assert!(String::from_utf8_lossy(&r.out.stderr).contains("index unreadable"));
        assert!(r.calls().is_empty(), "cargo ran: {:?}", r.calls());
    }

    #[test]
    fn publish_script_scratch_folders_are_unique_for_equal_names() {
        let mut seen = vec![scratch_dir("x"), scratch_dir("x")];
        let threads: Vec<_> = (0..2)
            .map(|_| std::thread::spawn(|| scratch_dir("x")))
            .collect();
        for t in threads {
            seen.push(t.join().expect("thread"));
        }
        let mut sorted = seen.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 4, "scratch folders repeat: {seen:?}");
    }

    #[test]
    fn publish_script_skips_crates_already_in_the_index() {
        let r = run(
            "skip-index",
            "publish",
            &["sigillr-model", "sigillr-telemetry"],
            &[],
            &[],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        let calls = r.calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].contains("-p sigillr-client"));
    }

    #[test]
    fn publish_script_treats_already_exists_as_published() {
        let r = run(
            "exists",
            "publish",
            &["sigillr-model", "sigillr-telemetry"],
            &[(
                "sigillr-client.default",
                101,
                "error: crate sigillr-client@0.2.0 already exists on crates.io index",
            )],
            &[],
            &[("addafter.sigillr-client", "")],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        assert!(
            r.stdout()
                .contains("sigillr-client 0.2.0: skipped, already on crates.io")
        );
        assert!(!r.stdout().contains("sigillr-client 0.2.0: failed"));
    }

    #[test]
    fn publish_script_dry_run_covers_only_unpublished_crates() {
        let r = run(
            "dry-some",
            "dry-run",
            &["sigillr-model", "sigillr-telemetry"],
            &[],
            &[],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        assert_eq!(
            r.calls(),
            vec![
                "publish --dry-run --no-verify --locked -p sigillr-client",
                "check --lib --bins --locked -p sigillr-client"
            ]
        );
    }

    /// The dry run packages every pending crate once without building, then checks each crate's
    /// library and binaries alone, in order; no call publishes for real.
    #[test]
    fn publish_script_dry_run_packages_then_checks_each_crate_alone() {
        let r = run("dry-all", "dry-run", &[], &[], &[], &[]);
        assert!(r.out.status.success(), "{}", r.stdout());
        assert_eq!(
            r.calls(),
            vec![
                "publish --dry-run --no-verify --locked -p sigillr-model -p sigillr-telemetry -p sigillr-client",
                "check --lib --bins --locked -p sigillr-model",
                "check --lib --bins --locked -p sigillr-telemetry",
                "check --lib --bins --locked -p sigillr-client",
            ]
        );
        assert!(
            !r.calls()
                .iter()
                .any(|c| c.starts_with("publish ") && !c.contains("--dry-run"))
        );
    }

    /// A failing check stops the run at that crate and names it.
    #[test]
    fn publish_script_dry_run_stops_on_a_failing_crate() {
        let r = run(
            "dry-fail",
            "dry-run",
            &[],
            &[("check.sigillr-telemetry", 101, "error: could not compile")],
            &[],
            &[],
        );
        assert!(!r.out.status.success());
        let text = format!("{}{}", r.stdout(), String::from_utf8_lossy(&r.out.stderr));
        assert!(text.contains("sigillr-telemetry"), "{text}");
        let calls = r.calls();
        assert!(
            calls
                .iter()
                .any(|c| c == "check --lib --bins --locked -p sigillr-telemetry")
        );
        assert!(
            !calls
                .iter()
                .any(|c| c == "check --lib --bins --locked -p sigillr-client")
        );
    }

    /// MNT-007 R-5. With SKIP_VERIFY=1 every publish call carries `--no-verify` and the dry run's
    /// call is the packaging call and carries it too; without it, no call does.
    #[test]
    fn publish_script_skips_verification_when_asked() {
        let r = run(
            "skip-verify",
            "publish",
            &[],
            &[],
            &[("SKIP_VERIFY", "1")],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        let calls = r.calls();
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(
            calls
                .iter()
                .all(|c| c.starts_with("publish -p ") && c.contains("--no-verify")),
            "{calls:?}"
        );
        assert_eq!(
            r.stdout()
                .matches("verification skipped: the dry run of this commit packaged the crates and checked each one's library and binaries")
                .count(),
            1
        );

        let r = run("noskip", "publish", &[], &[], &[], &[]);
        assert!(r.out.status.success(), "{}", r.stdout());
        assert!(!r.calls().iter().any(|c| c.contains("--no-verify")));
        assert!(!r.stdout().contains("verification skipped"));

        let r = run(
            "skip-dry",
            "dry-run",
            &[],
            &[],
            &[("SKIP_VERIFY", "1")],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        assert!(
            !r.calls()
                .iter()
                .any(|c| !c.contains("--dry-run") && c.contains("--no-verify")),
            "{:?}",
            r.calls()
        );
        assert!(!r.stdout().contains("verification skipped"));
    }

    #[test]
    fn publish_script_dry_run_with_nothing_pending_runs_no_cargo() {
        let r = run(
            "dry-none",
            "dry-run",
            &ORDER.split_whitespace().collect::<Vec<_>>(),
            &[],
            &[],
            &[],
        );
        assert!(r.out.status.success(), "{}", r.stdout());
        assert!(r.calls().is_empty());
    }
}

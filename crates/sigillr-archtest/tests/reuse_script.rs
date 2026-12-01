//! `scripts/find-dry-run.sh` picks the release dry run a tag run may reuse (MNT-007 R-4). It runs
//! against a stand-in `gh` in a temporary folder: no network.

#[cfg(unix)]
mod script {
    use sigillr_archtest::repo_root;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const SHA: &str = "caa1aa0caa1aa0caa1aa0caa1aa0caa1aa0caa1a";

    /// A stand-in `gh`: records its arguments and prints the runs file.
    const GH: &str = r#"#!/bin/sh
D="$(dirname "$0")"
echo "$*" >"$D/call"
cat "$D/runs.json"
"#;

    fn run(name: &str, runs: &str) -> (String, String, bool) {
        let dir = std::env::temp_dir().join(format!("sigillr-reuse-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        let gh = dir.join("gh");
        fs::write(&gh, GH).expect("stand-in");
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::write(dir.join("runs.json"), runs).expect("runs");
        let out = sigillr_testkit::tool::run_tool(
            Command::new("bash")
                .arg("scripts/find-dry-run.sh")
                .arg(SHA)
                .current_dir(repo_root())
                .env("GH", &gh)
                .env("GITHUB_REPOSITORY", "owner/repo"),
            sigillr_testkit::tool::TOOL_TIMEOUT,
        )
        .expect("run the script");
        let call = fs::read_to_string(dir.join("call")).unwrap_or_default();
        let _ = fs::remove_dir_all(&dir);
        (
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            call,
            out.status.success(),
        )
    }

    fn entry(id: u64, title: &str, branch: &str, created: &str) -> String {
        format!(
            "{{\"id\":{id},\"display_title\":\"{title}\",\"head_branch\":\"{branch}\",\"created_at\":\"{created}\"}}"
        )
    }

    fn runs(entries: &[String]) -> String {
        format!("{{\"workflow_runs\":[{}]}}", entries.join(","))
    }

    #[test]
    fn find_dry_run_picks_the_newest_successful_main_dry_run_of_the_commit() {
        let title = format!("release dry run {SHA}");
        let other = "release dry run 0000000000000000000000000000000000000000";

        // The newest of two matching runs wins, whatever the order of the list.
        let list = runs(&[
            entry(11, &title, "main", "2026-11-30T08:00:00Z"),
            entry(12, &title, "main", "2026-11-30T09:00:00Z"),
            entry(10, &title, "main", "2026-11-29T09:00:00Z"),
        ]);
        let (out, call, ok) = run("newest", &list);
        assert!(ok);
        assert_eq!(out, "12");
        assert!(
            call.contains(&format!("head_sha={SHA}"))
                && call.contains("event=workflow_dispatch")
                && call.contains("status=success")
                && call.contains("repos/owner/repo/actions/workflows/release.yml/runs"),
            "the query is `{call}`"
        );

        // A run titled for another commit, one on another branch and one that is not a dry run.
        let list = runs(&[
            entry(21, other, "main", "2026-11-30T09:00:00Z"),
            entry(22, &title, "feature", "2026-11-30T09:30:00Z"),
            entry(23, "release v0.2.1", "main", "2026-11-30T09:45:00Z"),
        ]);
        let (out, _, ok) = run("none", &list);
        assert!(ok, "no match is not an error");
        assert_eq!(out, "");

        // A matching run among the others is found.
        let list = runs(&[
            entry(31, other, "main", "2026-11-30T10:00:00Z"),
            entry(32, &title, "main", "2026-11-30T09:00:00Z"),
        ]);
        assert_eq!(run("mixed", &list).0, "32");

        // An empty list.
        let (out, _, ok) = run("empty", &runs(&[]));
        assert!(ok);
        assert_eq!(out, "");
    }
}

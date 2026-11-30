//! The weekly image scan notices a release without a published image instead of failing (DEF-012).

#[cfg(unix)]
mod script {
    use sigillr_archtest::repo_root;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::{Command, Output};

    const CURL: &str = r#"#!/bin/sh
D="$(dirname "$0")"
echo "$*" >>"$D/calls"
code="$(cat "$D/status")"
if [ "$code" = fail ]; then exit 7; fi
printf %s "$code"
"#;

    struct Run {
        dir: PathBuf,
        out: Output,
    }

    impl Run {
        fn text(&self) -> String {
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

    /// Runs the script against a stand-in `curl` that answers `status` (`fail`: exits 7).
    fn run(name: &str, status: &str) -> Run {
        let dir =
            std::env::temp_dir().join(format!("sigillr-imgpub-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        let curl = dir.join("curl");
        fs::write(&curl, CURL).expect("curl");
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o755)).expect("chmod");
        fs::write(dir.join("status"), status).expect("status");
        let path = format!(
            "{}:{}",
            dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out = Command::new("bash")
            .args([
                "scripts/image-published.sh",
                "ghcr.io/startr-trade/sigillr",
                "0.2.0",
            ])
            .current_dir(repo_root())
            .env("PATH", path)
            .env("GITHUB_TOKEN", "tok")
            .env("RETRY_SECONDS", "0")
            .output()
            .expect("run the script");
        Run { dir, out }
    }

    #[test]
    fn image_published_script_exits_3_when_the_manifest_is_absent() {
        let r = run("absent", "404");
        assert_eq!(r.out.status.code(), Some(3), "{}", r.text());
        assert!(r.text().contains("no such manifest"));
        let calls = r.calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert!(calls[0].contains("https://ghcr.io/v2/startr-trade/sigillr/manifests/0.2.0"));
        assert!(calls[0].contains("Authorization: Bearer dG9r"));
    }

    #[test]
    fn image_published_script_exits_0_when_the_manifest_exists() {
        let r = run("present", "200");
        assert_eq!(r.out.status.code(), Some(0), "{}", r.text());
        assert!(r.text().contains("published"));
    }

    #[test]
    fn image_published_script_fails_on_any_other_answer() {
        for (status, requests) in [("401", 1), ("403", 1), ("500", 3), ("fail", 3)] {
            let r = run(&format!("other-{status}"), status);
            assert_eq!(r.out.status.code(), Some(1), "{status}: {}", r.text());
            assert!(r.text().contains("cannot tell"), "{status}: {}", r.text());
            assert_eq!(r.calls().len(), requests, "{status}");
        }
    }
}

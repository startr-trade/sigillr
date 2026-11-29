//! The quickstart (FTR-003): the guide shows the same commands the two scripts run (R-3); every
//! request either script makes is pinned to the local instance (R-2, supporting); the Compose
//! file's images are pinned and the scripts' default image follows the workspace version; the
//! state folder is ignored by git; and the PowerShell script parses and holds its Windows-only
//! forms (Q-H), which no runner here executes.

mod archtest {
    use std::path::Path;
    use std::process::Command;

    use sigillr_archtest::{read, repo_root};

    /// The marker above each command the guide must show.
    const MARKER: &str = "# doc: ";

    /// The bash script's derivation of the workspace version (verbatim).
    const SH_VERSION_LINE: &str = r#"sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1"#;

    /// The PowerShell script's derivation of the workspace version (verbatim).
    const PS1_VERSION_LINE: &str = r#"$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.*)"$' | Select-Object -First 1).Matches[0].Groups[1].Value"#;

    /// The default image's repository, before the version.
    const IMAGE_PREFIX: &str = "ghcr.io/startr-trade/sigillr:";

    /// The fewest `# doc:` pairs each script must have.
    const MIN_PAIRS: usize = 14;

    /// Trimmed, with every run of whitespace collapsed to one space.
    fn collapse(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// The `(name, command)` pairs of `text`: after a line whose trimmed form starts with
    /// `# doc: `, the next non-empty line, joined with the lines after it while the collected
    /// text ends in `cont` (which is dropped), trimmed and whitespace-collapsed.
    pub(super) fn doc_steps(text: &str, cont: char) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let Some(name) = line.trim().strip_prefix(MARKER) else {
                continue;
            };
            let mut command = String::new();
            for next in lines.by_ref() {
                let t = next.trim();
                if command.is_empty() && t.is_empty() {
                    continue;
                }
                if let Some(head) = t.strip_suffix(cont) {
                    command.push_str(head);
                    command.push(' ');
                } else {
                    command.push_str(t);
                    break;
                }
            }
            out.push((collapse(name), collapse(&command)));
        }
        out
    }

    /// The part of `text` from the line `heading` up to the next `## ` heading.
    pub(super) fn section<'a>(text: &'a str, heading: &str) -> Option<&'a str> {
        let start = text
            .match_indices(heading)
            .find(|(i, _)| {
                (*i == 0 || text[..*i].ends_with('\n'))
                    && text[i + heading.len()..]
                        .chars()
                        .next()
                        .is_none_or(|c| c == '\n' || c == '\r')
            })?
            .0;
        let body = &text[start + heading.len()..];
        let end = body.find("\n## ").map_or(body.len(), |i| i + 1);
        Some(&body[..end])
    }

    /// The contents of every fenced block opened with `` ```lang ``, concatenated.
    pub(super) fn fenced(text: &str, lang: &str) -> String {
        let open = format!("```{lang}");
        let mut out = String::new();
        let mut inside = false;
        for line in text.lines() {
            let t = line.trim();
            if inside {
                if t.starts_with("```") {
                    inside = false;
                } else {
                    out.push_str(line);
                    out.push('\n');
                }
            } else if t == open {
                inside = true;
            }
        }
        out
    }

    /// Where `guide` differs from `script` (first differing pair), or too few pairs.
    fn pairs_problem(
        label: &str,
        script: &[(String, String)],
        guide: &[(String, String)],
    ) -> Option<String> {
        if script.len() < MIN_PAIRS {
            return Some(format!(
                "{label}: only {} `# doc:` pairs, at least {MIN_PAIRS} expected",
                script.len()
            ));
        }
        for i in 0..script.len().max(guide.len()) {
            match (script.get(i), guide.get(i)) {
                (Some(s), Some(g)) if s == g => {}
                (s, g) => {
                    return Some(format!(
                        "{label}: pair {} differs: script {s:?}, guide {g:?}",
                        i + 1
                    ));
                }
            }
        }
        None
    }

    /// Every way the guide and the README fail to show what the two scripts run (R-3).
    pub(super) fn doc_problems(sh: &str, ps1: &str, guide: &str, readme: &str) -> Vec<String> {
        let mut problems = Vec::new();
        let sh_pairs = doc_steps(sh, '\\');
        let ps1_pairs = doc_steps(ps1, '`');
        let sh_guide = section(guide, "## What the script runs")
            .map(|s| doc_steps(&fenced(s, "sh"), '\\'))
            .unwrap_or_default();
        let ps1_guide = section(guide, "## What the PowerShell script runs")
            .map(|s| doc_steps(&fenced(s, "powershell"), '`'))
            .unwrap_or_default();
        problems.extend(pairs_problem("scripts/quickstart.sh", &sh_pairs, &sh_guide));
        problems.extend(pairs_problem(
            "scripts/quickstart.ps1",
            &ps1_pairs,
            &ps1_guide,
        ));
        let sh_names: Vec<&String> = sh_pairs.iter().map(|(n, _)| n).collect();
        let ps1_names: Vec<&String> = ps1_pairs.iter().map(|(n, _)| n).collect();
        if sh_names != ps1_names {
            problems.push(format!(
                "the two scripts' steps differ: sh {sh_names:?}, ps1 {ps1_names:?}"
            ));
        }
        match section(readme, "## Quick start") {
            None => problems.push("README.md has no `## Quick start` section".into()),
            Some(quick) => {
                for needle in [
                    "scripts/quickstart.sh",
                    "quickstart.ps1",
                    "(docs/guide/quickstart.md)",
                ] {
                    if !quick.contains(needle) {
                        problems.push(format!("README.md's Quick start does not hold {needle}"));
                    }
                }
            }
        }
        problems
    }

    #[test]
    fn quickstart_doc_matches_script() {
        let problems = doc_problems(
            &read("scripts/quickstart.sh"),
            &read("scripts/quickstart.ps1"),
            &read("docs/guide/quickstart.md"),
            &read("README.md"),
        );
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// A script, its guide section and a README that agree, built from `steps`.
    fn sample(steps: &[(&str, &str)]) -> (String, String, String, String) {
        let mut sh = String::new();
        let mut ps1 = String::new();
        let mut guide = String::from("# Quickstart\n\n## What the script runs\n\n```sh\n");
        let mut ps_guide = String::from("## What the PowerShell script runs\n\n```powershell\n");
        for (name, cmd) in steps {
            sh.push_str(&format!("  # doc: {name}\n  {cmd} \\\n    --flag\n"));
            ps1.push_str(&format!("# doc: {name}\n& {cmd} `\n  --flag\n"));
            guide.push_str(&format!("# doc: {name}\n{cmd} --flag\n"));
            ps_guide.push_str(&format!("# doc: {name}\n& {cmd} --flag\n"));
        }
        guide.push_str("```\n\n");
        ps_guide.push_str("```\n\n## Next\n");
        guide.push_str(&ps_guide);
        let readme = "## Quick start\n\nscripts/quickstart.sh or scripts\\quickstart.ps1, see \
                      [the guide](docs/guide/quickstart.md).\n\n## Install\n"
            .to_string();
        (sh, ps1, guide, readme)
    }

    fn sample_steps() -> Vec<(String, String)> {
        (1..=15)
            .map(|i| (format!("step {i}"), format!("tool{i} run")))
            .collect()
    }

    #[test]
    fn quickstart_doc_matches_script_catches_a_reordered_step() {
        let owned = sample_steps();
        let steps: Vec<(&str, &str)> = owned
            .iter()
            .map(|(a, b)| (a.as_str(), b.as_str()))
            .collect();
        let (sh, ps1, guide, readme) = sample(&steps);
        assert!(
            doc_problems(&sh, &ps1, &guide, &readme).is_empty(),
            "{:?}",
            doc_problems(&sh, &ps1, &guide, &readme)
        );
        // The guide shows steps 1 and 2 the other way round.
        let swapped = guide
            .replacen("# doc: step 1\n", "# doc: TMP\n", 1)
            .replacen("# doc: step 2\n", "# doc: step 1\n", 1)
            .replacen("# doc: TMP\n", "# doc: step 2\n", 1);
        assert!(!doc_problems(&sh, &ps1, &swapped, &readme).is_empty());
        // A changed command in the PowerShell section only.
        let changed = guide.replace("& tool3 run --flag", "& tool3 run --other");
        assert!(!doc_problems(&sh, &ps1, &changed, &readme).is_empty());
        // The scripts' step lists differ.
        let renamed = ps1.replace("# doc: step 4\n", "# doc: step four\n");
        assert!(!doc_problems(&sh, &renamed, &guide, &readme).is_empty());
        // Too few pairs.
        let few: Vec<(&str, &str)> = steps.iter().take(MIN_PAIRS - 1).copied().collect();
        let (sh, ps1, guide, readme) = sample(&few);
        assert!(!doc_problems(&sh, &ps1, &guide, &readme).is_empty());
        // A README without the link.
        let (sh, ps1, guide, _) = sample(&steps);
        let bare = "## Quick start\n\nscripts/quickstart.sh and quickstart.ps1\n".to_string();
        assert!(!doc_problems(&sh, &ps1, &guide, &bare).is_empty());
    }

    /// The non-comment lines holding `needle`, each joined with its continuation lines.
    fn commands_with(text: &str, needle: &str, cont: char) -> Vec<String> {
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            let t = lines[i].trim();
            if t.starts_with('#') || !t.contains(needle) {
                i += 1;
                continue;
            }
            let mut command = String::new();
            while i < lines.len() {
                let t = lines[i].trim();
                i += 1;
                if let Some(head) = t.strip_suffix(cont) {
                    command.push_str(head);
                    command.push(' ');
                } else {
                    command.push_str(t);
                    break;
                }
            }
            out.push(collapse(&command));
        }
        out
    }

    /// `${name}` written as `$name`, so both scripts' forms read the same.
    fn unbrace(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(i) = rest.find("${") {
            out.push_str(&rest[..i]);
            let after = &rest[i + 2..];
            match after.find('}') {
                Some(j) => {
                    out.push('$');
                    out.push_str(&after[..j]);
                    rest = &after[j + 1..];
                }
                None => {
                    out.push_str(&rest[i..]);
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// Why one curl command is not pinned to the local instance, if it is not.
    fn curl_problem(command: &str) -> Option<String> {
        let c = unbrace(command);
        if !c.contains("--noproxy '*'") {
            return Some(format!("no --noproxy '*': {command}"));
        }
        let resolve = c
            .split("--resolve ")
            .skip(1)
            .map(|r| r.split_whitespace().next().unwrap_or(""))
            .collect::<Vec<_>>();
        if resolve.is_empty() || resolve.iter().any(|r| !r.contains(":127.0.0.1")) {
            return Some(format!("no --resolve to 127.0.0.1: {command}"));
        }
        let urls: Vec<&str> = c.split("https://").skip(1).collect();
        if urls.is_empty() {
            return Some(format!("no https:// URL: {command}"));
        }
        if urls
            .iter()
            .any(|u| !(u.starts_with("$public:") || u.starts_with("$login:")))
        {
            return Some(format!(
                "a URL other than https://$public: or https://$login:: {command}"
            ));
        }
        None
    }

    /// Words that would make a script reach another host.
    fn network_problems(label: &str, text: &str, ps1: bool) -> Vec<String> {
        let mut problems = Vec::new();
        for line in text.lines() {
            let t = line.trim();
            if t.starts_with('#') {
                continue;
            }
            let words: Vec<&str> = t
                .split(|c: char| c.is_whitespace() || "|;&()\"'{}".contains(c))
                .filter(|w| !w.is_empty())
                .collect();
            for w in &words {
                if ["wget", "nc", "ssh"].contains(w) {
                    problems.push(format!("{label}: network command `{w}`: {t}"));
                }
            }
            for phrase in ["git clone", "docker pull", "docker login"] {
                if collapse(t).contains(phrase) {
                    problems.push(format!("{label}: network command `{phrase}`: {t}"));
                }
            }
            if ps1 {
                let lower = t.to_ascii_lowercase();
                for cmdlet in [
                    "invoke-webrequest",
                    "invoke-restmethod",
                    "webclient",
                    "httpclient",
                ] {
                    if lower.contains(cmdlet) {
                        problems.push(format!("{label}: `{cmdlet}`: {t}"));
                    }
                }
                for w in &words {
                    let lw = w.to_ascii_lowercase();
                    if lw == "iwr" || lw == "irm" {
                        problems.push(format!("{label}: `{w}`: {t}"));
                    }
                }
            }
        }
        problems
    }

    /// Every request in the bash script that is not pinned to the local instance. Lines that
    /// print text (`printf`, `echo`) are not commands: the summary prints the curl lines the
    /// person may run themselves.
    pub(super) fn sh_curl_problems(sh: &str) -> Vec<String> {
        let mut problems: Vec<String> = commands_with(sh, "curl ", '\\')
            .into_iter()
            .filter(|c| !(c.starts_with("printf ") || c.starts_with("echo ")))
            .filter_map(|c| curl_problem(&c))
            .map(|p| format!("scripts/quickstart.sh: {p}"))
            .collect();
        problems.extend(network_problems("scripts/quickstart.sh", sh, false));
        problems
    }

    /// Every request in the PowerShell script that is not pinned to the local instance.
    pub(super) fn ps1_curl_problems(ps1: &str) -> Vec<String> {
        let mut problems: Vec<String> = commands_with(ps1, "& $curl", '`')
            .into_iter()
            .filter_map(|c| curl_problem(&c))
            .map(|p| format!("scripts/quickstart.ps1: {p}"))
            .collect();
        problems.extend(network_problems("scripts/quickstart.ps1", ps1, true));
        problems
    }

    #[test]
    fn quickstart_curls_stay_local() {
        let sh = read("scripts/quickstart.sh");
        let ps1 = read("scripts/quickstart.ps1");
        assert!(
            commands_with(&sh, "curl ", '\\').len() >= 3,
            "scripts/quickstart.sh: fewer curl commands than the three requests"
        );
        assert!(
            commands_with(&ps1, "& $curl", '`').len() >= 3,
            "scripts/quickstart.ps1: fewer `& $curl` commands than the three requests"
        );
        let mut problems = sh_curl_problems(&sh);
        problems.extend(ps1_curl_problems(&ps1));
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn quickstart_curls_stay_local_catches_an_outside_request() {
        let good = "curl -sS --noproxy '*' --resolve \"$public:$port:127.0.0.1\" \\\n  \
                    --cacert x \"https://$public:$port/v1/keys/x\"\n";
        assert!(
            sh_curl_problems(good).is_empty(),
            "{:?}",
            sh_curl_problems(good)
        );
        let no_proxy = good.replace("--noproxy '*' ", "");
        assert!(!sh_curl_problems(&no_proxy).is_empty());
        let other_host = good.replace("https://$public:", "https://example.org:");
        assert!(!sh_curl_problems(&other_host).is_empty());
        let other_resolve = good.replace("127.0.0.1", "192.0.2.1");
        assert!(!sh_curl_problems(&other_resolve).is_empty());
        assert!(!sh_curl_problems("wget https://example.org\n").is_empty());
        assert!(!sh_curl_problems("docker pull postgres\n").is_empty());

        let ps_good = "& $curl -sS --noproxy '*' --resolve \"${login}:${port}:127.0.0.1\" \"https://${login}:${port}/signup\"\n";
        assert!(
            ps1_curl_problems(ps_good).is_empty(),
            "{:?}",
            ps1_curl_problems(ps_good)
        );
        let ps_bad = ps_good.replace("${login}:${port}/signup", "example.org/signup");
        assert!(!ps1_curl_problems(&ps_bad).is_empty());
        assert!(!ps1_curl_problems("Invoke-RestMethod -Uri $u\n").is_empty());
        assert!(!ps1_curl_problems("$r = iwr $u\n").is_empty());
        assert!(!ps1_curl_problems("[Net.Http.HttpClient]::new()\n").is_empty());
    }

    /// The `postgres:…@sha256:…` reference on an `image:` line of `text`.
    fn postgres_ref(text: &str) -> Option<String> {
        text.lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("image:"))
            .map(str::trim)
            .find(|r| r.starts_with("postgres:"))
            .map(str::to_owned)
    }

    /// The `image-smoke` job of a workflow, up to the next job.
    fn image_smoke_job(release: &str) -> Option<&str> {
        let start = release.find("\n  image-smoke:\n")? + 1;
        let body = &release[start + "  image-smoke:\n".len()..];
        let end = body
            .match_indices('\n')
            .map(|(i, _)| i + 1)
            .find(|&i| {
                let rest = &body[i..];
                rest.len() > 2
                    && rest.starts_with("  ")
                    && !rest.starts_with("   ")
                    && !rest.starts_with("  #")
            })
            .unwrap_or(body.len());
        Some(&body[..end])
    }

    pub(super) fn pinned_problems(compose: &str, release: &str) -> Vec<String> {
        let mut problems = Vec::new();
        let ours = postgres_ref(compose);
        match &ours {
            None => problems.push("compose.yaml has no postgres image".into()),
            Some(r) => {
                let digest = r.split_once("@sha256:").map(|(_, d)| d).unwrap_or("");
                if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
                    problems.push(format!(
                        "compose.yaml's postgres is not pinned by digest: {r}"
                    ));
                }
            }
        }
        let theirs = image_smoke_job(release).and_then(postgres_ref);
        if ours.is_some() && ours != theirs {
            problems.push(format!(
                "compose.yaml's postgres {ours:?} is not the image-smoke job's {theirs:?}"
            ));
        }
        let sigillr_uses_qs_image = compose
            .lines()
            .map(str::trim)
            .any(|l| l.starts_with("image:") && l.contains("${QS_IMAGE"));
        if !sigillr_uses_qs_image {
            problems.push("compose.yaml's sigillr image is not ${QS_IMAGE…}".into());
        }
        problems
    }

    #[test]
    fn quickstart_images_pinned() {
        let problems = pinned_problems(
            &read("deploy/quickstart/compose.yaml"),
            &read(".github/workflows/release.yml"),
        );
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn quickstart_images_pinned_catches_a_tag_or_a_drift() {
        let d1 = "a".repeat(64);
        let d2 = "b".repeat(64);
        let release = format!(
            "jobs:\n  image-smoke:\n    services:\n      postgres:\n        image: postgres:17@sha256:{d1}\n  publish-image:\n    x: 1\n"
        );
        let good = format!(
            "services:\n  postgres:\n    image: postgres:17@sha256:{d1}\n  sigillr:\n    image: ${{QS_IMAGE:?x}}\n"
        );
        assert!(
            pinned_problems(&good, &release).is_empty(),
            "{:?}",
            pinned_problems(&good, &release)
        );
        let tag = good.replace(&format!("@sha256:{d1}"), "");
        assert!(!pinned_problems(&tag, &release).is_empty());
        let drift = good.replace(&d1, &d2);
        assert!(!pinned_problems(&drift, &release).is_empty());
        let fixed = good.replace("${QS_IMAGE:?x}", "sigillr:latest");
        assert!(!pinned_problems(&fixed, &release).is_empty());
    }

    pub(super) fn version_problems(sh: &str, ps1: &str) -> Vec<String> {
        let mut problems = Vec::new();
        for (label, text, line) in [
            ("scripts/quickstart.sh", sh, SH_VERSION_LINE),
            ("scripts/quickstart.ps1", ps1, PS1_VERSION_LINE),
        ] {
            if !text.contains(line) {
                problems.push(format!("{label} does not derive the version with: {line}"));
            }
            if !text.contains(IMAGE_PREFIX) {
                problems.push(format!(
                    "{label} does not default to {IMAGE_PREFIX}<version>"
                ));
            }
        }
        problems
    }

    #[test]
    fn quickstart_image_matches_version() {
        let problems = version_problems(
            &read("scripts/quickstart.sh"),
            &read("scripts/quickstart.ps1"),
        );
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        // The line the bash script runs reads the workspace version.
        let cargo = read("Cargo.toml");
        let first = cargo.lines().find_map(|l| {
            l.strip_prefix("version = \"")
                .and_then(|r| r.strip_suffix('"'))
        });
        let workspace = cargo.split("[workspace.package]").nth(1).and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("version = \"")
                    .and_then(|r| r.strip_suffix('"'))
            })
        });
        assert!(first.is_some(), "Cargo.toml has no `version = \"…\"` line");
        assert_eq!(
            first, workspace,
            "the first version line is not [workspace.package]'s"
        );
    }

    #[test]
    fn quickstart_image_matches_version_catches_a_fixed_tag() {
        let sh = format!(
            "version=\"$(cd \"$root\" && {SH_VERSION_LINE})\"\nimage=\"{IMAGE_PREFIX}$version\"\n"
        );
        let ps1 = format!("{PS1_VERSION_LINE}\n$image = \"{IMAGE_PREFIX}$version\"\n");
        assert!(version_problems(&sh, &ps1).is_empty());
        let fixed = "image=ghcr.io/startr-trade/sigillr:0.1.0\n";
        assert!(!version_problems(fixed, &ps1).is_empty());
        let other = ps1.replace(IMAGE_PREFIX, "docker.io/sigillr:");
        assert!(!version_problems(&sh, &other).is_empty());
    }

    pub(super) fn ignore_problems(gitignore: &str) -> Vec<String> {
        if gitignore
            .lines()
            .any(|l| l.trim() == "deploy/quickstart/state/")
        {
            Vec::new()
        } else {
            vec![".gitignore has no line deploy/quickstart/state/".into()]
        }
    }

    #[test]
    fn quickstart_state_dir_ignored() {
        let problems = ignore_problems(&read(".gitignore"));
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn quickstart_state_dir_ignored_catches_a_missing_line() {
        assert!(ignore_problems("/target\n# deploy/quickstart/state/\n").len() == 1);
        assert!(ignore_problems("/target\ndeploy/quickstart/\n").len() == 1);
    }

    /// The parser's errors for the file at `path`, or `None` when no PowerShell is on `PATH`.
    fn ps_parse_errors(path: &Path) -> Option<Vec<String>> {
        let shell = if cfg!(windows) { "powershell" } else { "pwsh" };
        let quoted = path.display().to_string().replace('\'', "''");
        let script = format!(
            "$errs = $null; $tokens = $null; \
             [void][System.Management.Automation.Language.Parser]::ParseFile('{quoted}', [ref]$tokens, [ref]$errs); \
             if ($errs) {{ $errs | ForEach-Object {{ [Console]::Out.WriteLine($_.ToString()) }}; exit 1 }}"
        );
        let output = match Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        {
            Ok(o) => o,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => panic!("cannot run {shell}: {e}"),
        };
        if output.status.success() {
            Some(Vec::new())
        } else {
            let mut errs: Vec<String> = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::to_owned)
                .collect();
            errs.extend(
                String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .map(str::to_owned),
            );
            if errs.is_empty() {
                errs.push(format!("{shell} exited {}", output.status));
            }
            Some(errs)
        }
    }

    #[test]
    fn quickstart_ps1_parses() {
        let path = repo_root().join("scripts").join("quickstart.ps1");
        match ps_parse_errors(&path) {
            None => eprintln!("skip quickstart_ps1_parses: neither powershell nor pwsh is on PATH"),
            Some(errs) => assert!(
                errs.is_empty(),
                "scripts/quickstart.ps1:\n{}",
                errs.join("\n")
            ),
        }
    }

    #[test]
    fn quickstart_ps1_parses_catches_a_syntax_error() {
        let path = std::env::temp_dir().join(format!(
            "sigillr-archtest-quickstart-bad-{}.ps1",
            std::process::id()
        ));
        std::fs::write(&path, "if ($true) {\n  Write-Output 'unclosed'\n").expect("write sample");
        let result = ps_parse_errors(&path);
        let _ = std::fs::remove_file(&path);
        match result {
            None => eprintln!(
                "skip quickstart_ps1_parses_catches_a_syntax_error: neither powershell nor pwsh is on PATH"
            ),
            Some(errs) => assert!(!errs.is_empty(), "the parser accepted an unclosed block"),
        }
    }

    /// The Windows-only forms the PowerShell script must hold, which no runner here executes.
    pub(super) fn windows_branch_problems(ps1: &str) -> Vec<String> {
        let mut problems = Vec::new();
        let code: Vec<&str> = ps1
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .collect();
        let has = |needle: &str| code.iter().any(|l| l.contains(needle));
        let has_line = |a: &str, b: &str| code.iter().any(|l| l.contains(a) && l.contains(b));
        if !has_line("icacls", "/inheritance:r") {
            problems.push("no `icacls … /inheritance:r` owner-only ACL".into());
        }
        if !(has("curl.exe") && has("--version") && has("'OpenSSL'")) {
            problems.push("no check that curl.exe --version names OpenSSL".into());
        }
        if !has_line("QS_UID", "65532") {
            problems.push("no QS_UID 65532 for Docker Desktop".into());
        }
        if !has("[version]'7.3'") {
            problems.push("no '7.3' switch for the empty passphrase".into());
        }
        if !has("[IO.File]::WriteAllText") {
            problems.push("no [IO.File]::WriteAllText for state files".into());
        }
        for line in &code {
            if line.to_ascii_lowercase().contains("out-file") {
                problems.push(format!("Out-File writes UTF-16 in 5.1: {}", line.trim()));
            }
            let squeezed: String = line.split_whitespace().collect();
            if squeezed.contains(">\"$dir") || squeezed.contains(">$dir") {
                problems.push(format!("a `>` redirection into $dir: {}", line.trim()));
            }
        }
        problems
    }

    #[test]
    fn quickstart_ps1_windows_branch() {
        let problems = windows_branch_problems(&read("scripts/quickstart.ps1"));
        assert!(
            problems.is_empty(),
            "scripts/quickstart.ps1:\n{}",
            problems.join("\n")
        );
    }

    #[test]
    fn quickstart_ps1_windows_branch_catches_a_missing_form() {
        let good = "& icacls $dir /inheritance:r /grant:r \"$($env:USERNAME):(OI)(CI)F\"\n\
                    foreach ($c in @('curl.exe')) { $first = (& $c --version); if (\"$first\" -match 'OpenSSL') {} }\n\
                    $env:QS_UID = '65532'\n\
                    $noPass = if ($PSVersionTable.PSVersion -lt [version]'7.3') { '\"\"' } else { '' }\n\
                    [IO.File]::WriteAllText(\"$dir/port\", \"$port`n\")\n";
        assert!(
            windows_branch_problems(good).is_empty(),
            "{:?}",
            windows_branch_problems(good)
        );
        let no_acl = good.replace("/inheritance:r ", "");
        assert!(!windows_branch_problems(&no_acl).is_empty());
        let redirect = format!("{good}& $openssl rand -hex 24 > \"$dir/secrets/db-password\"\n");
        assert!(!windows_branch_problems(&redirect).is_empty());
        let out_file = format!("{good}$x | Out-File \"$dir/port\"\n");
        assert!(!windows_branch_problems(&out_file).is_empty());
    }
}

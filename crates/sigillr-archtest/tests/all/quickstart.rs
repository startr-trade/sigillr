//! The quickstart (FTR-003, FTR-014): the guide shows the same commands the bash and the PowerShell
//! scripts run (R-3); every request they make is pinned to the local instance (R-2, supporting);
//! the Compose file's images are pinned and the script's default image follows the workspace
//! version; and the state folder is ignored by git.

mod archtest {

    use sigillr_archtest::{read, read_path, workspace_manifest};

    /// The marker above each command the guide must show.
    const MARKER: &str = "# doc: ";

    /// The bash script's derivation of the workspace version (verbatim).
    const SH_VERSION_LINE: &str = r#"sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n1"#;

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

    /// Every way the guide and the README fail to show what the bash script runs (R-3).
    pub(super) fn doc_problems(sh: &str, guide: &str, readme: &str) -> Vec<String> {
        let mut problems = Vec::new();
        let sh_pairs = doc_steps(sh, '\\');
        let sh_guide = section(guide, "## What the script runs")
            .map(|s| doc_steps(&fenced(s, "sh"), '\\'))
            .unwrap_or_default();
        problems.extend(pairs_problem("scripts/quickstart.sh", &sh_pairs, &sh_guide));
        match section(readme, "## Quick start") {
            None => problems.push("README.md has no `## Quick start` section".into()),
            Some(quick) => {
                for needle in ["scripts/quickstart.sh", "(docs/guide/quickstart.md)"] {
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
            &read("docs/guide/quickstart.md"),
            &read("README.md"),
        );
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// Where the guide's PowerShell block differs from the PowerShell script's `# doc:` pairs (the
    /// continuation character is the backtick), or too few pairs.
    pub(super) fn ps_doc_problems(ps: &str, guide: &str) -> Vec<String> {
        let script = doc_steps(ps, '`');
        let shown = section(guide, "## What the script runs")
            .map(|s| doc_steps(&fenced(s, "powershell"), '`'))
            .unwrap_or_default();
        pairs_problem("scripts/quickstart.ps1", &script, &shown)
            .into_iter()
            .collect()
    }

    #[test]
    fn quickstart_doc_matches_powershell_script() {
        let ps = read("scripts/quickstart.ps1");
        let guide = read("docs/guide/quickstart.md");
        let problems = ps_doc_problems(&ps, &guide);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        let readme = read("README.md");
        let quick = section(&readme, "## Quick start").expect("README.md has a Quick start");
        assert!(
            quick.contains("scripts\\quickstart.ps1"),
            "README.md's Quick start does not name scripts\\quickstart.ps1"
        );
        // The bash and the PowerShell scripts show the same steps, in the same order.
        let sh_names: Vec<String> = doc_steps(&read("scripts/quickstart.sh"), '\\')
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        let ps_names: Vec<String> = doc_steps(&ps, '`').into_iter().map(|(n, _)| n).collect();
        assert_eq!(sh_names, ps_names, "the two scripts' `# doc:` names differ");
    }

    #[test]
    fn quickstart_doc_matches_powershell_script_catches_a_change() {
        let ps = "# doc: one\n& tool one `\n  -x\n# doc: two\n& tool two\n".to_string();
        let steps = |n: usize| {
            (1..=n)
                .map(|i| format!("# doc: step {i}\n& tool{i} run `\n  --flag\n"))
                .collect::<String>()
        };
        let guide = |body: &str| format!("## What the script runs\n\n```powershell\n{body}```\n");
        let script = steps(MIN_PAIRS);
        let shown: String = (1..=MIN_PAIRS)
            .map(|i| format!("# doc: step {i}\n& tool{i} run --flag\n"))
            .collect();
        assert!(ps_doc_problems(&script, &guide(&shown)).is_empty());
        assert!(
            !ps_doc_problems(&script, &guide(&shown.replace("tool3 run", "tool3 walk"))).is_empty()
        );
        assert!(!ps_doc_problems(&script, "## What the script runs\n").is_empty());
        assert!(!ps_doc_problems(&ps, &guide("")).is_empty());
    }

    /// A script, its guide section and a README that agree, built from `steps`.
    fn sample(steps: &[(&str, &str)]) -> (String, String, String) {
        let mut sh = String::new();
        let mut guide = String::from("# Quickstart\n\n## What the script runs\n\n```sh\n");
        for (name, cmd) in steps {
            sh.push_str(&format!("  # doc: {name}\n  {cmd} \\\n    --flag\n"));
            guide.push_str(&format!("# doc: {name}\n{cmd} --flag\n"));
        }
        guide.push_str("```\n\n## Next\n");
        let readme = "## Quick start\n\nscripts/quickstart.sh, see \
                      [the guide](docs/guide/quickstart.md).\n\n## Install\n"
            .to_string();
        (sh, guide, readme)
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
        let (sh, guide, readme) = sample(&steps);
        assert!(
            doc_problems(&sh, &guide, &readme).is_empty(),
            "{:?}",
            doc_problems(&sh, &guide, &readme)
        );
        // The guide shows steps 1 and 2 the other way round.
        let swapped = guide
            .replacen("# doc: step 1\n", "# doc: TMP\n", 1)
            .replacen("# doc: step 2\n", "# doc: step 1\n", 1)
            .replacen("# doc: TMP\n", "# doc: step 2\n", 1);
        assert!(!doc_problems(&sh, &swapped, &readme).is_empty());
        // A changed command in the guide.
        let changed = guide.replace("tool3 run --flag", "tool3 run --other");
        assert!(!doc_problems(&sh, &changed, &readme).is_empty());
        // Too few pairs.
        let few: Vec<(&str, &str)> = steps.iter().take(MIN_PAIRS - 1).copied().collect();
        let (sh, guide, readme) = sample(&few);
        assert!(!doc_problems(&sh, &guide, &readme).is_empty());
        // A README without the link.
        let (sh, guide, _) = sample(&steps);
        let bare = "## Quick start\n\nscripts/quickstart.sh\n".to_string();
        assert!(!doc_problems(&sh, &guide, &bare).is_empty());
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
    fn network_problems(label: &str, text: &str) -> Vec<String> {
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
        problems.extend(network_problems("scripts/quickstart.sh", sh));
        problems
    }

    #[test]
    fn quickstart_curls_stay_local() {
        let sh = read("scripts/quickstart.sh");
        assert!(
            commands_with(&sh, "curl ", '\\').len() >= 3,
            "scripts/quickstart.sh: fewer curl commands than the three requests"
        );
        let problems = sh_curl_problems(&sh);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// Every request in the PowerShell script that is not pinned to the local instance: the
    /// `& $curl …` calls, and any cmdlet or tool that reaches a host.
    pub(super) fn ps_curl_problems(ps: &str) -> Vec<String> {
        let mut problems: Vec<String> = commands_with(ps, "& $curl ", '`')
            .into_iter()
            .filter(|c| !c.starts_with("Out-Line "))
            .filter_map(|c| curl_problem(&c))
            .map(|p| format!("scripts/quickstart.ps1: {p}"))
            .collect();
        problems.extend(network_problems("scripts/quickstart.ps1", ps));
        for line in ps.lines() {
            let t = line.trim();
            if t.starts_with('#') {
                continue;
            }
            for cmdlet in [
                "Invoke-WebRequest",
                "Invoke-RestMethod",
                "Test-NetConnection",
                "Start-BitsTransfer",
                "System.Net.WebClient",
                "iwr ",
                "irm ",
            ] {
                if t.contains(cmdlet) {
                    problems.push(format!(
                        "scripts/quickstart.ps1: network command `{cmdlet}`: {t}"
                    ));
                }
            }
        }
        problems
    }

    #[test]
    fn quickstart_powershell_curls_stay_local() {
        let ps = read("scripts/quickstart.ps1");
        assert!(
            commands_with(&ps, "& $curl ", '`').len() >= 3,
            "scripts/quickstart.ps1: fewer curl commands than the three requests"
        );
        let problems = ps_curl_problems(&ps);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn quickstart_powershell_curls_stay_local_catches_an_outside_request() {
        let good = "$code = & $curl -sS --noproxy '*' --resolve \"${public}:${port}:127.0.0.1\" `\n  \
                    --cacert x \"https://${public}:${port}/v1/keys/x\"\n";
        assert!(
            ps_curl_problems(good).is_empty(),
            "{:?}",
            ps_curl_problems(good)
        );
        assert!(!ps_curl_problems(&good.replace("--noproxy '*' ", "")).is_empty());
        assert!(
            !ps_curl_problems(&good.replace("https://${public}:", "https://example.org:"))
                .is_empty()
        );
        assert!(!ps_curl_problems(&good.replace("127.0.0.1", "192.0.2.1")).is_empty());
        assert!(!ps_curl_problems("Invoke-WebRequest https://example.org\n").is_empty());
    }

    /// Every `-o` in the PowerShell script's curl calls that names no path: followed by `$null`,
    /// which PowerShell drops before a native command sees it, or by nothing (DEF-050 R-4).
    fn ps_output_problems(ps: &str) -> Vec<String> {
        let mut problems = Vec::new();
        for command in commands_with(ps, "& $curl ", '`') {
            let words: Vec<&str> = command.split_whitespace().collect();
            for (i, w) in words.iter().enumerate() {
                if *w != "-o" {
                    continue;
                }
                match words.get(i + 1) {
                    None => problems.push(format!(
                        "scripts/quickstart.ps1: -o with no path: {command}"
                    )),
                    Some(next) if next.eq_ignore_ascii_case("$null") => problems.push(format!(
                        "scripts/quickstart.ps1: -o $null, which PowerShell drops: {command}"
                    )),
                    Some(_) => {}
                }
            }
        }
        problems
    }

    #[test]
    fn quickstart_ps1_gives_every_curl_output_a_path() {
        let good = "& $curl -sS -o \"$dir/client/x.json\" \"https://${login}:${port}/x\"\n";
        assert!(ps_output_problems(good).is_empty());
        assert!(!ps_output_problems(&good.replace("\"$dir/client/x.json\"", "$null")).is_empty());
        assert!(!ps_output_problems("& $curl -sS -o\n").is_empty());
        let ps = read("scripts/quickstart.ps1");
        let problems = ps_output_problems(&ps);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    /// DEF-054 R-2: every default user_id a script draws maps its hex digits to the letters g to
    /// p, so no draw holds the run of digits the user_id rules refuse as a phone number.
    #[test]
    fn default_user_ids_hold_no_digit() {
        for path in ["scripts/quickstart.sh", "scripts/kind-smoke.sh"] {
            let text = read(path);
            let draws: Vec<&str> = text
                .lines()
                .filter(|l| l.contains("user_id=") && l.contains("rand -hex"))
                .collect();
            assert!(!draws.is_empty(), "{path}: no default user_id draw found");
            for l in draws {
                assert!(
                    l.contains("rand -hex 4 | tr 0-9 g-p)"),
                    "{path}: a default user_id keeps its digits: {l}"
                );
            }
        }
        let ps = read("scripts/quickstart.ps1");
        let hex = ps
            .lines()
            .position(|l| l.contains("$qsHex = ") && l.contains("rand -hex 4"))
            .expect("quickstart.ps1: no default user_id draw found");
        let next = ps.lines().nth(hex + 1).unwrap_or_default();
        assert!(
            next.contains("$qsUser = 'qs-'") && next.contains("[char](103 + [int][string]$_)"),
            "quickstart.ps1: the default user_id keeps its digits: {next}"
        );
        assert!(
            !ps.lines()
                .any(|l| l.contains("$qsUser = 'qs-'") && l.contains("rand -hex")),
            "quickstart.ps1: a default user_id takes the hex draw as it is"
        );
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
    }

    /// The `postgres:…@sha256:…` reference on an `image:` line of `text`.
    fn postgres_ref(text: &str) -> Option<String> {
        text.lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix("image:"))
            .map(str::trim)
            .find(|r| r.starts_with("docker.io/library/postgres:"))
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
            "jobs:\n  image-smoke:\n    services:\n      postgres:\n        image: docker.io/library/postgres:17@sha256:{d1}\n  publish-image:\n    x: 1\n"
        );
        let good = format!(
            "services:\n  postgres:\n    image: docker.io/library/postgres:17@sha256:{d1}\n  sigillr:\n    image: ${{QS_IMAGE:?x}}\n"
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

    pub(super) fn version_problems(sh: &str) -> Vec<String> {
        let label = "scripts/quickstart.sh";
        let mut problems = Vec::new();
        if !sh.contains(SH_VERSION_LINE) {
            problems.push(format!(
                "{label} does not derive the version with: {SH_VERSION_LINE}"
            ));
        }
        if !sh.contains(IMAGE_PREFIX) {
            problems.push(format!(
                "{label} does not default to {IMAGE_PREFIX}<version>"
            ));
        }
        problems
    }

    #[test]
    fn quickstart_image_matches_version() {
        let problems = version_problems(&read("scripts/quickstart.sh"));
        assert!(problems.is_empty(), "{}", problems.join("\n"));
        // The line the bash script runs reads the workspace version.
        let cargo = read_path(&workspace_manifest());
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
        assert!(version_problems(&sh).is_empty());
        let fixed = "image=ghcr.io/startr-trade/sigillr:0.1.0\n";
        assert!(!version_problems(fixed).is_empty());
        let other = sh.replace(IMAGE_PREFIX, "docker.io/sigillr:");
        assert!(!version_problems(&other).is_empty());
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

    /// DEF-033 R-3. GitHub's PowerShell steps exit with `$LASTEXITCODE` when it is set, so the
    /// preflight ends with `exit 0`: the exit code of its last external command (curl's Schannel
    /// handshake, reported but not asserted) does not become the step's result.
    #[test]
    fn windows_preflight_ends_with_exit_zero() {
        let script = read("scripts/quickstart-windows-check.ps1");
        let last = script
            .lines()
            .map(str::trim)
            .rfind(|l| !l.is_empty() && !l.starts_with('#'))
            .expect("a statement");
        assert_eq!(
            last, "exit 0",
            "the preflight's last statement is `{last}`, not `exit 0`"
        );
    }

    /// Runs `bash <script> <arg>` in the tool folder with one extra environment variable; the exit
    /// code and the standard output lines.
    #[cfg(unix)]
    fn run_print(script: &str, arg: &str, env: Option<(&str, &str)>) -> (i32, Vec<String>) {
        let mut cmd = std::process::Command::new("bash");
        cmd.arg(sigillr_archtest::repo_root().join(script))
            .arg(arg)
            .current_dir(sigillr_archtest::repo_root());
        if let Some((k, v)) = env {
            cmd.env(k, v);
        }
        let out = sigillr_testkit::tool::run_tool(&mut cmd, sigillr_testkit::tool::TOOL_TIMEOUT)
            .expect("the script runs");
        (
            out.status.code().expect("an exit code"),
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(str::to_owned)
                .collect(),
        )
    }

    /// The `image:` values of a compose file, trimmed, without those starting `${`.
    #[cfg(unix)]
    fn compose_images(text: &str) -> Vec<String> {
        text.lines()
            .filter_map(|l| l.trim_start().strip_prefix("image:"))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.starts_with("${"))
            .collect()
    }

    /// DEF-068 R-1. The script reads the compose file's digest-pinned images as written, with or
    /// without a registry host.
    #[cfg(unix)]
    #[test]
    fn quickstart_test_reads_the_compose_images() {
        assert!(
            read("scripts/quickstart-test.sh").contains("--print-images"),
            "the script has no --print-images mode"
        );
        let (code, mut lines) = run_print("scripts/quickstart-test.sh", "--print-images", None);
        assert_eq!(code, 0, "the real compose file");
        let mut want = compose_images(&read("deploy/quickstart/compose.yaml"));
        lines.sort();
        want.sort();
        assert_eq!(lines, want, "the printed images are the compose file's");

        let dir = std::env::temp_dir().join(format!("sigillr-qs-images-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("fixture dir");
        let pg = format!("postgres:17@sha256:{}", "a".repeat(64));
        let bao = format!("openbao/openbao:2.7.3@sha256:{}", "b".repeat(64));
        let fixture = dir.join("short.yaml");
        std::fs::write(&fixture, format!("    image: {pg}\n    image: {bao}\n")).expect("fixture");
        let env = (
            "SIGILLR_QUICKSTART_TEST_COMPOSE",
            fixture.to_str().expect("utf-8"),
        );
        let (code, lines) = run_print("scripts/quickstart-test.sh", "--print-images", Some(env));
        assert_eq!(code, 0, "short names");
        assert_eq!(lines, vec![pg, bao.clone()], "short names as written");

        let unpinned = dir.join("unpinned.yaml");
        std::fs::write(
            &unpinned,
            format!("    image: docker.io/library/postgres:17\n    image: {bao}\n"),
        )
        .expect("fixture");
        let env = (
            "SIGILLR_QUICKSTART_TEST_COMPOSE",
            unpinned.to_str().expect("utf-8"),
        );
        let (code, _) = run_print("scripts/quickstart-test.sh", "--print-images", Some(env));
        assert_eq!(code, 1, "an unpinned postgres image");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

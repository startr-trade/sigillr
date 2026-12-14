//! The release workflow checks CI first and publishes nothing in a dry run (FEAT-007).

use sigillr_archtest::read;
use std::collections::BTreeMap;

struct Job {
    needs: Vec<String>,
    body: String,
}

/// The jobs of release.yml: name -> (`needs`, raw text), read by indentation (no YAML dependency).
fn jobs(text: &str) -> BTreeMap<String, Job> {
    let mut out: BTreeMap<String, Job> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_jobs = false;
    for line in text.lines() {
        if line.starts_with("jobs:") {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        if line.starts_with("  ") && !line.starts_with("   ") && line.trim_end().ends_with(':') {
            let name = line.trim().trim_end_matches(':').to_string();
            out.insert(
                name.clone(),
                Job {
                    needs: vec![],
                    body: String::new(),
                },
            );
            current = Some(name);
            continue;
        }
        if let Some(job) = current.as_ref().and_then(|n| out.get_mut(n)) {
            job.body.push_str(line);
            job.body.push('\n');
            if let Some(v) = line.strip_prefix("    needs:") {
                job.needs = v
                    .trim()
                    .trim_matches(['[', ']'])
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
        }
    }
    out
}

fn reaches(jobs: &BTreeMap<String, Job>, from: &str, target: &str) -> bool {
    let mut stack = vec![from.to_string()];
    let mut seen = vec![];
    while let Some(j) = stack.pop() {
        if seen.contains(&j) {
            continue;
        }
        seen.push(j.clone());
        for n in jobs.get(&j).map(|j| j.needs.clone()).unwrap_or_default() {
            if n == target {
                return true;
            }
            stack.push(n);
        }
    }
    false
}

/// Every job other than `ci-green` waits (directly or through another job) for `ci-green`, and the
/// steps of `publish` that publish are skipped when `dry_run` is set.
#[test]
fn release_workflow_checks_ci_first() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    assert!(jobs.contains_key("ci-green"), "no ci-green job");
    for name in jobs.keys().filter(|n| *n != "ci-green") {
        assert!(
            reaches(&jobs, name, "ci-green"),
            "job `{name}` does not need ci-green"
        );
    }
    let publish = jobs.get("publish").expect("no publish job");
    let mut publishing_steps = 0;
    for step in publish.body.split("\n      - ").skip(1) {
        let publishes = step.contains("run: scripts/publish-crates.sh publish")
            || step.contains("gh release create");
        if publishes {
            publishing_steps += 1;
            assert!(
                step.contains("if:") && step.contains("inputs.dry_run"),
                "a publishing step is not skipped on dry_run:\n{step}"
            );
        }
    }
    assert_eq!(
        publishing_steps, 2,
        "expected cargo publish and gh release create"
    );
    assert!(
        publish.body.contains(&format!("run: {DRY_RUN}\n")),
        "publish does not run the publish script's dry run first"
    );
}

/// R-5. `artifact-scan` runs Trivy over the archives and the SBOM (HIGH,CRITICAL, fixable only,
/// failing the job), runs in a dry run too, and `publish` needs it.
#[test]
fn release_workflow_scans_artifacts_before_publish() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let scan = jobs.get("artifact-scan").expect("no artifact-scan job");
    assert!(scan.body.contains("aquasecurity/trivy-action@"));
    assert!(scan.body.contains("scan-type: fs"), "no fs scan");
    assert!(scan.body.contains("scan-type: sbom"), "no sbom scan");
    assert!(scan.body.contains("severity: HIGH,CRITICAL"));
    assert!(scan.body.contains("ignore-unfixed: true"));
    assert!(scan.body.contains("exit-code: \"1\""));
    assert!(
        !scan.body.contains("dry_run") && !scan.body.contains("    if:"),
        "artifact-scan must run in a dry run too"
    );
    assert!(
        jobs.get("publish")
            .expect("no publish job")
            .needs
            .iter()
            .any(|n| n == "artifact-scan"),
        "publish does not need artifact-scan"
    );
}

/// R-6. `publish` attests build provenance for the archives, and only `publish` and FEAT-023's
/// `publish-image` (which attests the image) may mint tokens.
#[test]
fn release_attests_build_provenance() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let publish = jobs.get("publish").expect("no publish job");
    assert!(
        publish.body.contains("actions/attest-build-provenance@"),
        "publish has no attest-build-provenance step"
    );
    assert!(
        publish.body.contains("artifacts/*.tar.gz") && publish.body.contains("artifacts/*.zip")
    );
    assert!(
        publish.body.contains("id-token: write") && publish.body.contains("attestations: write")
    );
    for (name, job) in &jobs {
        if name != "publish" && name != "publish-image" {
            assert!(
                !job.body.contains("id-token: write") && !job.body.contains("attestations: write"),
                "job `{name}` must not have id-token or attestations write"
            );
        }
    }
    let top = text.split("\njobs:").next().expect("header");
    assert!(
        !top.contains("id-token: write"),
        "top-level permissions grant id-token"
    );
}

/// DEF-002 R-1. cargo-cyclonedx picks the package by `--manifest-path`; it has no `-p`.
#[test]
fn sbom_step_selects_the_crate_by_manifest_path() {
    let text = read(".github/workflows/release.yml");
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("cargo cyclonedx"))
        .expect("release.yml runs cargo cyclonedx");
    let args: Vec<&str> = line.split_whitespace().collect();
    assert!(
        args.windows(2)
            .any(|w| w == ["--manifest-path", "crates/sigillr/Cargo.toml"]),
        "the sbom step must select the crate with --manifest-path crates/sigillr/Cargo.toml: {line}"
    );
    assert!(
        !args
            .iter()
            .any(|a| *a == "-p" || a.starts_with("--package")),
        "cargo cyclonedx has no -p/--package option: {line}"
    );
}

/// DEF-003 R-1. kanbanr writes the notes to `docs/guide/releases/v<version>.md`: the release step
/// reads that path from the tag name as is, and a step that also runs on dry runs checks the file exists.
#[test]
fn release_notes_path_matches_kanbanr() {
    let text = read(".github/workflows/release.yml");
    assert!(
        text.contains("--notes-file \"docs/guide/releases/${GITHUB_REF_NAME}.md\""),
        "gh release create must read docs/guide/releases/${{GITHUB_REF_NAME}}.md"
    );
    assert!(
        text.contains("test -f \"docs/guide/releases/v${version}.md\""),
        "a dry-run step must check docs/guide/releases/v${{version}}.md exists"
    );
    for entry in
        std::fs::read_dir(sigillr_archtest::repo_root().join("docs/guide/releases")).unwrap()
    {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name != "README.md" {
            assert!(
                name.starts_with('v') && name.ends_with(".md"),
                "release notes {name} are not named v<version>.md"
            );
        }
    }
}

/// FTR-004 T6, MNT-003. `publish` dry-runs `sigillr-client` with the rest of the set (the dry run
/// runs in a dry run too and excludes only crates outside the set), then publishes it in
/// `PUBLISH_ORDER` before the server crate (skipped on dry_run).
#[test]
fn release_workflow_publishes_client() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let publish = jobs.get("publish").expect("no publish job");
    let steps = steps(&publish.body);
    let dry = find_step(&steps, DRY_RUN);
    let real = publish_loop_step(&steps);
    assert!(
        !DRY_RUN.contains("--exclude sigillr-client"),
        "the dry run must cover the client"
    );
    assert!(
        dry < real,
        "the client's dry run must come before its publish"
    );
    assert!(
        steps[real].contains("if:") && steps[real].contains("inputs.dry_run"),
        "the client's publish step is not skipped on dry_run:\n{}",
        steps[real]
    );
    assert!(
        !steps[dry].contains("if:"),
        "the client's dry run must run in a dry run too"
    );
    let order = publish_order(&publish.body);
    let at = |name: &str| {
        order
            .iter()
            .position(|c| c == name)
            .unwrap_or_else(|| panic!("PUBLISH_ORDER does not name {name}"))
    };
    assert!(
        at("sigillr-client") < at("sigillr"),
        "the client must be published before the server crate"
    );
}

/// The one dry run of the publish job: every published crate, before any is uploaded.
const DRY_RUN: &str = "scripts/publish-crates.sh dry-run";

/// The step that publishes: the script, in `publish` mode.
const PUBLISH: &str = "scripts/publish-crates.sh publish";

/// The steps of a job body, each from its `- ` line.
fn steps(body: &str) -> Vec<&str> {
    body.split("\n      - ").skip(1).collect()
}

/// The index of the step whose `run:` line is exactly `command`.
fn find_step(steps: &[&str], command: &str) -> usize {
    steps
        .iter()
        .position(|s| s.lines().any(|l| l.trim() == format!("run: {command}")))
        .unwrap_or_else(|| panic!("publish has no step running `{command}`"))
}

/// The index of the step that publishes, through the script.
fn publish_loop_step(steps: &[&str]) -> usize {
    find_step(steps, PUBLISH)
}

/// `PUBLISH_ORDER` from the publish job's `env`: the one list of the crates published, in order.
fn publish_order(body: &str) -> Vec<String> {
    body.lines()
        .find_map(|l| l.trim().strip_prefix("PUBLISH_ORDER:"))
        .expect("the publish job sets no PUBLISH_ORDER")
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// A workspace package as `cargo metadata --no-deps` gives it.
struct Package {
    version: String,
    /// `None`: publishable anywhere; `Some([])`: `publish = false`.
    publish: Option<Vec<String>>,
    description: String,
    readme: Option<String>,
    dir: std::path::PathBuf,
    /// Workspace dependencies that the published manifest keeps: normal and build ones, and dev
    /// ones that carry a version (a path-only dev-dependency is dropped by `cargo publish`).
    kept: Vec<String>,
    /// Workspace normal dependencies only.
    normal: Vec<String>,
}

fn workspace_packages() -> BTreeMap<String, Package> {
    let out = std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .current_dir(sigillr_archtest::cargo_root())
        .output()
        .expect("cannot run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("cargo metadata JSON");
    let list: Vec<&serde_json::Value> = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter(|p| {
            sigillr_archtest::under_tool_root(std::path::Path::new(
                p["manifest_path"].as_str().expect("manifest_path"),
            ))
        })
        .collect();
    let names: Vec<&str> = list
        .iter()
        .map(|p| p["name"].as_str().expect("name"))
        .collect();
    list.iter()
        .map(|p| {
            let name = p["name"].as_str().expect("name").to_owned();
            let deps = p["dependencies"].as_array().expect("dependencies");
            let workspace_dep = |d: &&serde_json::Value| {
                let n = d["name"].as_str().expect("dep name");
                names.contains(&n) && n != name
            };
            let pick = |keep: &dyn Fn(&serde_json::Value) -> bool| {
                deps.iter()
                    .filter(|d| workspace_dep(d))
                    .filter(|d| keep(d))
                    .map(|d| d["name"].as_str().expect("dep name").to_owned())
                    .collect::<Vec<_>>()
            };
            let normal = pick(&|d| d["kind"].is_null());
            let kept =
                pick(&|d| d["kind"].as_str() != Some("dev") || d["req"].as_str() != Some("*"));
            let manifest =
                std::path::PathBuf::from(p["manifest_path"].as_str().expect("manifest_path"));
            let pkg = Package {
                version: p["version"].as_str().expect("version").to_owned(),
                publish: p["publish"].as_array().map(|a| {
                    a.iter()
                        .map(|r| r.as_str().expect("registry").to_owned())
                        .collect()
                }),
                description: p["description"].as_str().unwrap_or_default().to_owned(),
                readme: p["readme"].as_str().map(str::to_owned),
                dir: manifest.parent().expect("crate dir").to_path_buf(),
                kept,
                normal,
            };
            (name, pkg)
        })
        .collect()
}

/// MNT-003 R-1. The set published is computed, not listed: every workspace crate in the normal
/// dependency closure of `sigillr`, `sigillr` itself and `sigillr-client`. Each is publishable,
/// pinned exactly on its `[workspace.dependencies]` entry, and (other than those two) marked
/// internal with no stability promise in its description and README. Every other workspace crate
/// stays `publish = false` and is named only without a version, so `cargo publish` drops it.
/// `PUBLISH_ORDER` names exactly the set, each crate after the workspace crates it keeps; the one
/// dry run comes first and excludes only crates outside the set, and the publish loop skips a
/// crate only at its exact version and stops on any failure it does not wait out.
#[test]
fn release_publishes_every_crate_sigillr_needs() {
    let packages = workspace_packages();
    let mut set: Vec<String> = Vec::new();
    let mut stack = vec!["sigillr".to_owned()];
    while let Some(name) = stack.pop() {
        if !set.contains(&name) {
            stack.extend(packages[&name].normal.iter().cloned());
            set.push(name);
        }
    }
    if !set.iter().any(|n| n == "sigillr-client") {
        set.push("sigillr-client".into());
    }
    set.sort();

    let root: toml::Table = sigillr_archtest::read_path(&sigillr_archtest::workspace_manifest())
        .parse()
        .expect("root Cargo.toml");
    let ws_version = root["workspace"]["package"]["version"]
        .as_str()
        .expect("workspace version");
    let ws_deps = root["workspace"]["dependencies"]
        .as_table()
        .expect("workspace.dependencies");
    let mut problems = Vec::new();
    for (name, pkg) in &packages {
        let entry = ws_deps.get(name).and_then(|e| e.as_table());
        let pinned = entry
            .and_then(|e| e.get("version"))
            .and_then(|v| v.as_str());
        if set.contains(name) {
            if pkg.publish.as_ref().is_some_and(Vec::is_empty) {
                problems.push(format!("{name}: has publish = false, but sigillr needs it"));
            }
            // `sigillr` is the root: no crate depends on it, so it needs no entry.
            let unneeded = name == "sigillr" && entry.is_none();
            if !unneeded && pinned != Some(format!("={}", pkg.version).as_str()) {
                problems.push(format!(
                    "{name}: its [workspace.dependencies] entry must carry version = \"={}\", has {pinned:?}",
                    pkg.version
                ));
            }
            if name == "sigillr" || name == "sigillr-client" {
                continue;
            }
            if pkg.version != ws_version {
                problems.push(format!("{name}: must take version.workspace = true"));
            }
            if !(pkg.description.starts_with("Internal crate of Sigillr:")
                && pkg.description.ends_with("No stability promise."))
            {
                problems.push(format!(
                    "{name}: description must begin `Internal crate of Sigillr:` and end `No stability promise.`"
                ));
            }
            let readme = pkg.dir.join("README.md");
            if pkg.readme.as_deref() != Some("README.md") {
                problems.push(format!(
                    "{name}: must name readme = \"README.md\" (has {:?})",
                    pkg.readme
                ));
            }
            match std::fs::read_to_string(&readme) {
                Ok(text) => {
                    for needle in [
                        "internal part of",
                        "no stability promise",
                        "sigillr-client",
                        "lookup API",
                    ] {
                        if !text.contains(needle) {
                            problems.push(format!("{name}: README.md does not say `{needle}`"));
                        }
                    }
                }
                Err(e) => problems.push(format!("{name}: no README.md ({e})")),
            }
        } else {
            if !pkg.publish.as_ref().is_some_and(Vec::is_empty) {
                problems.push(format!(
                    "{name}: not needed by sigillr, so it must keep publish = false (or the server must depend on it)"
                ));
            }
            if pinned.is_some() {
                problems.push(format!(
                    "{name}: its [workspace.dependencies] entry must carry no version, so cargo publish drops it as a dev-dependency"
                ));
            }
        }
    }

    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let publish = jobs.get("publish").expect("no publish job");
    let order = publish_order(&publish.body);
    let mut sorted = order.clone();
    sorted.sort();
    if sorted != set {
        problems.push(format!(
            "PUBLISH_ORDER {order:?} must name exactly the set {set:?}"
        ));
    }
    for (i, name) in order.iter().enumerate() {
        for dep in packages
            .get(name)
            .map(|p| p.kept.clone())
            .unwrap_or_default()
        {
            if set.contains(&dep) && !order[..i].contains(&dep) {
                problems.push(format!(
                    "PUBLISH_ORDER: {name} comes before its dependency {dep}"
                ));
            }
        }
    }
    let steps = steps(&publish.body);
    let dry = find_step(&steps, DRY_RUN);
    let real = publish_loop_step(&steps);
    let step = steps[real];
    if dry > real {
        problems.push("the dry run must come before the publish step".into());
    }
    if steps[dry].contains("if:") {
        problems.push("the dry run must run in a dry-run release too".into());
    }
    if !step.contains("CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}") {
        problems.push("the publish step does not set CARGO_REGISTRY_TOKEN".into());
    }
    let script = read("scripts/publish-crates.sh");
    if !script.contains("for crate in $PUBLISH_ORDER; do") {
        problems.push("the script does not take its crates from PUBLISH_ORDER".into());
    }
    let timeout: u32 = publish
        .body
        .lines()
        .find_map(|l| l.strip_prefix("    timeout-minutes:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("the publish job has a timeout");
    if timeout < 150 {
        problems.push(format!(
            "the publish job's timeout ({timeout} min) must cover crates.io's limit on new crate names (150)"
        ));
    }

    // sigillr-web embeds two brand files; the published crate carries copies of them.
    for file in ["sigillr-lockup-light.svg", "sigillr-favicon.svg"] {
        let original = read(&format!("assets/brand/{file}"));
        let copy = read(&format!("crates/sigillr-web/assets/brand/{file}"));
        if original != copy {
            problems.push(format!(
                "crates/sigillr-web/assets/brand/{file} differs from assets/brand/{file}: copy it again from assets/brand/"
            ));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// DEF-022 R-1: the publish job's steps call the script, the dry run first and without an `if:`, the
/// publish skipped on a dry run and holding the token, and the job's timeout covers the limit wait.
#[test]
fn release_publish_steps_call_the_script() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let publish = jobs.get("publish").expect("no publish job");
    let steps = steps(&publish.body);
    let dry = find_step(&steps, DRY_RUN);
    let real = find_step(&steps, PUBLISH);
    assert!(dry < real, "the dry run must come before the publish");
    assert!(
        !steps[dry].contains("if:"),
        "the dry run must run on a dry run too"
    );
    assert!(
        steps[real].contains("if:") && steps[real].contains("inputs.dry_run"),
        "the publish step is not skipped on dry_run"
    );
    assert!(steps[real].contains("CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}"));
    assert!(!publish_order(&publish.body).is_empty());
    let timeout: u32 = publish
        .body
        .lines()
        .find_map(|l| l.strip_prefix("    timeout-minutes:"))
        .and_then(|v| v.trim().parse().ok())
        .expect("the publish job has a timeout");
    assert!(timeout >= 150, "timeout {timeout} is under 150 minutes");
}

/// DEF-022 R-3: the last step of `publish` uploads to a release that exists and creates one that does not.
#[test]
fn release_upload_resumes_an_existing_release() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let publish = jobs.get("publish").expect("no publish job");
    let steps = steps(&publish.body);
    let last = steps.last().expect("publish has steps");
    let view = last.find("gh release view").expect("no gh release view");
    let upload = last
        .find("gh release upload")
        .expect("no gh release upload");
    let create = last
        .find("gh release create \"")
        .expect("no gh release create");
    assert!(
        view < upload && upload < create,
        "upload belongs to the then-branch:\n{last}"
    );
    assert!(last.contains("--clobber"));
    assert!(
        last.contains("inputs.dry_run"),
        "the step must be skipped on dry_run"
    );
}

/// DEF-022 R-4: every `run:` block runs with pipefail: the workflow defaults to `bash`, and no step
/// names another shell than `bash`, `pwsh` or `powershell` (the Windows preflight runs under both PowerShells).
#[test]
fn release_runs_use_pipefail() {
    let text = read(".github/workflows/release.yml");
    let defaults = text
        .split("\ndefaults:\n")
        .nth(1)
        .expect("no top-level defaults:");
    let block: Vec<&str> = defaults.lines().take(3).collect();
    assert_eq!(block[0].trim(), "run:", "{block:?}");
    assert_eq!(block[1].trim(), "shell: bash", "{block:?}");
    for line in text
        .lines()
        .filter(|l| l.trim_start().starts_with("shell:"))
    {
        let shell = line.trim_start().trim_start_matches("shell:").trim();
        assert!(
            shell == "bash" || shell == "pwsh" || shell == "powershell",
            "unexpected shell: {line}"
        );
    }
}

/// The `sha256:` digest of the Dockerfile's `chef` stage image.
fn chef_digest() -> String {
    let dockerfile = read("Dockerfile");
    let from = dockerfile
        .lines()
        .find(|l| l.starts_with("FROM ") && l.trim_end().ends_with(" AS chef"))
        .expect("the Dockerfile has a `chef` stage");
    from.split_once("@sha256:")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .expect("the chef stage is pinned by digest")
        .to_string()
}

/// MNT-007 R-3 (build half). The Linux binary is built once: the `build` job's Linux entry runs the
/// build with `docker run` of the image whose digest is the Dockerfile's `chef` stage digest, strips
/// the binary before the archive is packaged, and uploads `image-binary`; no other job uploads it,
/// and no `sigillr-*` pattern matches that name. FTR-023: every Linux entry does so, for its own
/// target, and uploads `image-binary-${{ matrix.docker_arch }}`.
#[test]
fn release_linux_binary_is_built_once_in_the_builder_image() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let build = &jobs["build"].body;
    let digest = chef_digest();
    let containers: Vec<&str> = build
        .lines()
        .filter_map(|l| l.trim().strip_prefix("container:"))
        .map(str::trim)
        .collect();
    assert!(
        !containers.is_empty(),
        "the Linux matrix entries name a `container`"
    );
    for container in containers {
        assert!(
            container.starts_with("rust:1.99.0-bookworm@sha256:")
                && container.ends_with(digest.as_str()),
            "the build container {container} is not the Dockerfile's chef image (digest {digest})"
        );
    }
    assert!(
        build.contains("-e TARGET")
            && build
                .contains("sh -c 'cargo build --release --locked -p sigillr --target \"$TARGET\""),
        "the container build takes the entry's target"
    );
    assert!(
        build.contains("docker run --rm") && build.contains("\"$BUILDER\""),
        "the Linux build runs `docker run` of the matrix container"
    );
    assert!(
        build.contains("-e RUSTUP_TOOLCHAIN=1.99.0"),
        "the container build names the toolchain the image has"
    );
    let pos = |needle: &str| {
        build
            .find(needle)
            .unwrap_or_else(|| panic!("the build job has no `{needle}`"))
    };
    let (builder, strip, package) = (
        pos("name: build (Debian builder)"),
        pos("name: strip"),
        pos("name: package (unix)"),
    );
    assert!(
        builder < strip && strip < package,
        "the binary is built, then stripped, then packaged"
    );
    assert!(build.contains("strip \"target/${TARGET}/release/sigillr\""));
    assert!(build.contains("target/image-bin/sigillr"));
    assert!(build.contains("libgcc_s.so.1") && build.contains("dpkg-query -s libgcc-s1"));
    let host_build = build
        .lines()
        .position(|l| {
            l.contains("run: cargo build --release --locked -p sigillr --target \"$TARGET\"")
        })
        .expect("the other systems build on the runner");
    assert!(
        build
            .lines()
            .collect::<Vec<_>>()
            .into_iter()
            .take(host_build)
            .rev()
            .take(3)
            .any(|l| l.contains("if: ${{ !matrix.container")),
        "the runner build is skipped for the entry with a container"
    );
    for (name, job) in &jobs {
        let lines: Vec<&str> = job.body.lines().collect();
        let uploads = lines.iter().enumerate().any(|(i, l)| {
            l.trim() == "name: image-binary-${{ matrix.docker_arch }}"
                && lines[..i]
                    .iter()
                    .rev()
                    .find(|p| p.contains("uses:"))
                    .is_some_and(|p| p.contains("actions/upload-artifact@"))
        });
        assert_eq!(
            uploads,
            name == "build",
            "only the `build` job uploads image-binary-<arch> (checked job: {name})"
        );
    }
    assert!(
        build.contains("path: target/image-bin/\n"),
        "the upload keeps the folder, so lib/<triple>/ is kept"
    );
    let image = &jobs["image"].body;
    assert!(
        !image.contains("cargo build") && !image.contains("name: strip"),
        "the image job compiles and strips nothing"
    );
    assert!(
        image.contains("name: image-binary") && image.contains("BIN=bin-prebuilt"),
        "the image job downloads image-binary and builds from it"
    );
    assert!(!image.contains("sigillr-${{ matrix.target }}"));
    // `pattern: sigillr-*` is a glob over artifact names: image-binary must not match it.
    for l in text.lines().filter(|l| l.trim().starts_with("pattern:")) {
        let prefix = l
            .trim()
            .trim_start_matches("pattern:")
            .trim()
            .trim_end_matches('*');
        assert!(
            !"image-binary-".starts_with(prefix),
            "`{l}` would take image-binary-<arch>"
        );
    }
}

/// MNT-007 R-4. A dry run is titled by its commit: `run-name` and `scripts/find-dry-run.sh` use the
/// same text, `release dry run <sha>`.
#[test]
fn release_dry_runs_are_titled_by_commit() {
    let text = read(".github/workflows/release.yml");
    let run_name = text
        .lines()
        .find_map(|l| l.strip_prefix("run-name:"))
        .map(str::trim)
        .expect("release.yml has a run-name");
    assert_eq!(
        run_name,
        "${{ github.event_name == 'workflow_dispatch' && inputs.dry_run && format('release dry run {0}', github.sha) || format('release {0}', github.ref_name) }}"
    );
    let prefix = "release dry run ";
    let script = read("scripts/find-dry-run.sh");
    assert!(
        run_name.contains(&format!("format('{prefix}{{0}}', github.sha)")),
        "run-name titles a dry run by the commit"
    );
    assert!(
        script.contains(&format!("title=\"{prefix}${{sha}}\"")),
        "find-dry-run.sh looks for the same title"
    );
    assert!(script.contains(".head_branch == \"main\""));
}

/// MNT-007 R-4. The `reuse` job runs only for a tag and may read runs; every `build` entry takes the
/// dry run's archive, checks its checksum file before use and skips what compiles, strips and
/// packages when it did; the `image` job compiles nothing and takes `image-binary` from the run's own
/// `build` job, which holds the reused file.
#[test]
fn release_reuse_checks_files_before_use() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let reuse = &jobs["reuse"].body;
    assert!(reuse.contains("actions: read"), "reuse may read runs");
    assert!(
        reuse.contains("if: github.ref_type == 'tag'") && reuse.contains("scripts/find-dry-run.sh"),
        "reuse looks for a dry run only on a tag"
    );
    assert!(reuse.contains("run_id: ${{ steps.find.outputs.run_id }}"));
    assert_eq!(jobs["reuse"].needs, ["ci-green"]);
    let build = &jobs["build"];
    assert!(
        build.needs.iter().any(|n| n == "reuse"),
        "build needs reuse"
    );
    assert!(build.body.contains("id: reuse"), "build has the reuse step");
    let at = |needle: &str| {
        build
            .body
            .find(needle)
            .unwrap_or_else(|| panic!("the build job has no `{needle}`"))
    };
    let (download, check) = (at("gh run download"), at("-c -- *.sha256"));
    assert!(download < check, "the checksum is read after the download");
    assert!(
        check < at("name: build\n"),
        "the files are checked before the first compile step"
    );
    assert!(build.body.contains("--name \"sigillr-$TARGET\""));
    assert!(
        build
            .body
            .contains("--name \"image-binary-$WITH_IMAGE_BINARY\" --dir target/image-bin")
    );
    // Every step that compiles, strips or packages is skipped when the files were reused.
    for step in [
        "name: build\n",
        "name: build (Debian builder)",
        "name: strip",
        "name: package (unix)",
        "name: package (windows)",
    ] {
        let from = at(step);
        let block: String = build.body[from..]
            .lines()
            .take(4)
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            block.contains("steps.reuse.outputs.reused != 'true'"),
            "`{step}` is not skipped on a reuse:\n{block}"
        );
    }
    // The uploads run either way: the artifacts of this run are the ones later jobs download.
    let uploads = build.body.matches("actions/upload-artifact@").count();
    assert_eq!(uploads, 2);
    assert!(
        !build
            .body
            .split("actions/upload-artifact@")
            .skip(1)
            .any(|u| u.lines().take(3).any(|l| l.contains("reused"))),
        "an upload step is conditional on a reuse"
    );
    let image = &jobs["image"].body;
    assert!(
        !image.contains("cargo build") && !image.contains("gh run download"),
        "the image job compiles nothing and takes no files from another run"
    );
}

/// MNT-007 R-4. Attestation stays in the tag run: the `attest` step is in `publish`, over the
/// archives, whether built or reused, and in no other job; `publish` says which were reused.
#[test]
fn release_still_attests_in_the_publish_job() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    for (name, job) in &jobs {
        let attests = job.body.contains("actions/attest-build-provenance@");
        assert_eq!(
            attests,
            name == "publish" || name == "publish-image",
            "job {name}"
        );
    }
    let publish = &jobs["publish"];
    assert!(publish.needs.iter().any(|n| n == "reuse"));
    let body = &publish.body;
    let note = body
        .find("name: provenance note")
        .expect("a provenance note step");
    let attest = body.find("name: attest").expect("an attest step");
    assert!(note < attest, "the note comes before the attestation");
    assert!(body[note..attest].contains("GITHUB_STEP_SUMMARY"));
    assert!(body[note..attest].contains("needs.reuse.outputs.run_id"));
    let subjects = &body[attest..];
    assert!(subjects.contains("artifacts/*.tar.gz") && subjects.contains("artifacts/*.zip"));
}

/// MNT-007 R-5. Packaging is verified once per commit: `cargo publish` skips verification when the
/// run reuses a dry run's files (which that dry run verified), and the dry-run step stays
/// unconditional, so a tag run with nothing to reuse still verifies.
#[test]
fn release_publish_verifies_once_per_commit() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let publish = &jobs["publish"];
    assert!(publish.needs.iter().any(|n| n == "reuse"));
    let step = |name: &str| -> Vec<&str> {
        let lines: Vec<&str> = publish.body.lines().collect();
        let start = lines
            .iter()
            .position(|l| l.trim() == format!("- name: {name}"))
            .unwrap_or_else(|| panic!("publish has no step `{name}`"));
        let len = lines[start + 1..]
            .iter()
            .position(|l| l.trim_start().starts_with("- "))
            .unwrap_or(lines.len() - start - 1);
        lines[start..=start + len].to_vec()
    };
    let cargo = step("cargo publish").join("\n");
    assert!(
        cargo.contains("SKIP_VERIFY: ${{ needs.reuse.outputs.run_id != '' && '1' || '' }}"),
        "the publish step sets SKIP_VERIFY from the reuse output:\n{cargo}"
    );
    let dry = step("cargo publish --dry-run");
    assert!(
        !dry.iter().any(|l| l.trim_start().starts_with("if:")),
        "the dry-run step has no condition: {dry:?}"
    );
    assert!(
        dry.iter()
            .any(|l| l.contains("scripts/publish-crates.sh dry-run"))
    );
    assert!(!dry.iter().any(|l| l.contains("SKIP_VERIFY")));
}

/// The matrix entries of the `build` job: each `- target:` line and the lines after it.
fn build_entries(build: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let mut in_include = false;
    for l in build.lines() {
        let t = l.trim();
        if t == "include:" {
            in_include = true;
            continue;
        }
        if !in_include {
            continue;
        }
        if let Some(rest) = t.strip_prefix("- target:") {
            out.push(format!("target: {}\n", rest.trim()));
        } else if t.starts_with('#') {
            continue;
        } else if l.starts_with("          ") && !t.is_empty() && !out.is_empty() {
            out.last_mut()
                .expect("an entry")
                .push_str(&format!("{t}\n"));
        } else {
            break;
        }
    }
    out
}

/// FTR-023 R-3. The release builds a Linux arm64 archive on an arm64 runner: the `build` matrix has
/// `aarch64-unknown-linux-gnu` on `ubuntu-24.04-arm`; the `package (unix)` step, which writes the
/// `.sha256`, excludes no Linux entry; and `publish` expects five archives.
#[test]
fn release_builds_linux_arm64_archive_with_checksum() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let build = &jobs["build"].body;
    let entries = build_entries(build);
    assert_eq!(entries.len(), 5, "five build entries: {entries:?}");
    let arm = entries
        .iter()
        .find(|e| e.starts_with("target: aarch64-unknown-linux-gnu\n"))
        .expect("a build entry for aarch64-unknown-linux-gnu");
    assert!(
        arm.contains("os: ubuntu-24.04-arm\n"),
        "the Linux arm64 entry runs on ubuntu-24.04-arm: {arm}"
    );
    let package = build
        .find("name: package (unix)")
        .expect("a `package (unix)` step");
    let step: Vec<&str> = build[package..].lines().take(4).collect();
    let cond = step
        .iter()
        .find_map(|l| l.trim().strip_prefix("if:"))
        .map(str::trim)
        .expect("package (unix) has its condition");
    assert_eq!(
        cond, "runner.os != 'Windows' && steps.reuse.outputs.reused != 'true'",
        "package (unix) excludes no Linux entry"
    );
    assert!(
        build[package..].contains(".tar.gz.sha256"),
        "package (unix) writes the checksum file"
    );
    let publish = &jobs["publish"].body;
    assert!(
        publish.contains("| wc -l)\" -eq 5 || { echo \"expected five archives\"; exit 1; }"),
        "publish checks for five archives"
    );
}

/// FTR-023 R-5. A tag run takes each Linux platform's image binary from the dry run: both Linux
/// entries name a `docker_arch`, the reuse step downloads `image-binary-$WITH_IMAGE_BINARY` with
/// `WITH_IMAGE_BINARY: ${{ matrix.docker_arch }}` and compares it with the archive's binary, and the
/// upload is `image-binary-${{ matrix.docker_arch }}` of the whole `target/image-bin/` folder.
#[test]
fn release_reuses_each_platforms_image_binary() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let build = &jobs["build"].body;
    let entries = build_entries(build);
    let linux: Vec<&String> = entries
        .iter()
        .filter(|e| e.contains("-unknown-linux-gnu\n"))
        .collect();
    assert_eq!(linux.len(), 2, "two Linux entries: {linux:?}");
    for (e, arch) in linux.iter().zip(["amd64", "arm64"]) {
        assert!(
            e.contains(&format!("docker_arch: {arch}\n")) && e.contains("container: "),
            "the Linux entry has docker_arch {arch} and the builder container: {e}"
        );
    }
    assert!(
        entries
            .iter()
            .filter(|e| !e.contains("-unknown-linux-gnu\n"))
            .all(|e| !e.contains("docker_arch:")),
        "only the Linux entries name a docker_arch"
    );
    assert!(build.contains("WITH_IMAGE_BINARY: ${{ matrix.docker_arch }}"));
    let download = build
        .find("--name \"image-binary-$WITH_IMAGE_BINARY\" --dir target/image-bin")
        .expect("the reuse step downloads the entry's image binary");
    let cmp = build
        .find("| cmp - target/image-bin/sigillr")
        .expect("the reused image binary is compared with the archive's");
    assert!(download < cmp);
    let upload = build
        .find("name: image-binary-${{ matrix.docker_arch }}")
        .expect("the upload is named by docker_arch");
    assert!(
        build[upload..]
            .lines()
            .nth(1)
            .is_some_and(|l| l.trim() == "path: target/image-bin/"),
        "the upload takes the folder target/image-bin/"
    );
}

/// Whether a source file uses time's macros before its first `#[cfg(test)]` line, that is in
/// library code rather than in a test module at the end of the file.
fn uses_time_macros_outside_tests(text: &str) -> bool {
    const MACROS: [&str; 6] = [
        "time::macros",
        "format_description!",
        "datetime!",
        "date!(",
        "time!(",
        "offset!(",
    ];
    text.lines()
        .take_while(|l| l.trim() != "#[cfg(test)]")
        .filter(|l| !l.trim_start().starts_with("//"))
        .any(|l| MACROS.iter().any(|m| l.contains(m)))
}

fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// DEF-033 R-2. A crate is verified on its own when it is packaged, without the features other
/// workspace crates turn on, so a crate whose library code uses time's macros declares `macros`
/// on its normal `time` dependency (as `cargo metadata` resolves it, the workspace's features
/// included). A `[dev-dependencies]` line covers only its tests.
#[test]
fn time_macros_declared_where_used() {
    let out = std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
        .current_dir(sigillr_archtest::cargo_root())
        .output()
        .expect("cannot run cargo metadata");
    assert!(out.status.success(), "cargo metadata failed");
    let meta: serde_json::Value = serde_json::from_slice(&out.stdout).expect("cargo metadata JSON");
    let mut missing = vec![];
    for p in meta["packages"].as_array().expect("packages") {
        let name = p["name"].as_str().expect("name");
        let manifest =
            std::path::PathBuf::from(p["manifest_path"].as_str().expect("manifest_path"));
        if !sigillr_archtest::under_tool_root(&manifest) {
            continue;
        }
        let mut files = vec![];
        rust_files(
            &manifest.parent().expect("crate dir").join("src"),
            &mut files,
        );
        let users: Vec<_> = files
            .iter()
            .filter(|f| {
                uses_time_macros_outside_tests(&std::fs::read_to_string(f).unwrap_or_default())
            })
            .collect();
        if users.is_empty() {
            continue;
        }
        let declared = p["dependencies"]
            .as_array()
            .expect("dependencies")
            .iter()
            .any(|d| {
                d["name"] == "time"
                    && d["kind"].is_null()
                    && d["features"]
                        .as_array()
                        .is_some_and(|f| f.iter().any(|x| x == "macros"))
            });
        if !declared {
            missing.push(format!("{name} (uses them in {})", users[0].display()));
        }
    }
    assert!(
        missing.is_empty(),
        "crates that use time's macros in library code without `macros` on their normal time dependency: {missing:?}"
    );
}

#[test]
fn time_macros_check_skips_test_modules() {
    assert!(uses_time_macros_outside_tests(
        "use time::macros::format_description;\n"
    ));
    assert!(!uses_time_macros_outside_tests(
        "fn f() {}\n#[cfg(test)]\nmod tests {\n    use time::macros::datetime;\n}\n"
    ));
}

/// MNT-010 R-1. The dry run packages the crates without building them (each crate's library and
/// binaries are checked alone instead), and the workflow step that runs it keeps its name, has no
/// condition and calls the script in `dry-run` mode.
#[test]
fn release_dry_run_does_not_build_the_packages() {
    let script = read("scripts/publish-crates.sh");
    let branch = script
        .split("\n  dry-run)\n")
        .nth(1)
        .and_then(|rest| rest.split("\n  publish)\n").next())
        .expect("the script has a dry-run branch");
    let calls: Vec<&str> = branch
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("publish --dry-run"))
        .collect();
    assert!(
        !calls.is_empty(),
        "the dry-run branch makes no dry publish call"
    );
    for call in calls {
        assert!(
            call.contains("--no-verify"),
            "the dry-run branch builds the packages: {call}"
        );
    }

    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let body = &jobs["publish"].body;
    let steps = steps(body);
    let step = steps[find_step(&steps, DRY_RUN)];
    assert!(
        step.trim_start()
            .starts_with("name: cargo publish --dry-run"),
        "the dry-run step keeps its name:\n{step}"
    );
    assert!(
        !step.lines().any(|l| l.trim_start().starts_with("if:")),
        "the dry-run step has no condition:\n{step}"
    );
}

/// DEF-069 R-1, R-2. The jobs that publish (the crates, the attestations and the GitHub release in
/// `publish`, the dashboards, the image) wait, directly or through another job, for every other
/// job of the run, so nothing is published until every check has passed; a dry run runs the same
/// `publish` job after the same checks.
#[test]
fn release_publishes_only_after_every_check() {
    let jobs = jobs(&read(".github/workflows/release.yml"));
    const PUBLISHING: [&str; 3] = ["publish", "dashboards", "publish-image"];
    // Runs only when a manual run asks for it: needing it would skip every tag run's publish.
    const OPTIONAL: [&str; 1] = ["image-scan-selftest"];
    for p in PUBLISHING {
        for j in jobs
            .keys()
            .filter(|j| !PUBLISHING.contains(&j.as_str()) && !OPTIONAL.contains(&j.as_str()))
        {
            assert!(reaches(&jobs, p, j), "{p} does not wait for {j}");
        }
    }
    for (name, job) in &jobs {
        for o in OPTIONAL {
            assert!(
                !job.needs.iter().any(|n| n == o),
                "{name} needs the optional job {o}"
            );
        }
    }
    let publish = &jobs["publish"];
    assert!(
        !publish.body.lines().any(|l| l.starts_with("    if:")),
        "publish has a job-level condition: a dry run would skip it"
    );
    for need in ["quickstart", "image-scan"] {
        assert!(
            publish.needs.iter().any(|n| n == need),
            "publish does not need {need} directly"
        );
    }
    for (name, job) in jobs.iter().filter(|(n, _)| reaches(&jobs, "publish", n)) {
        assert!(
            !job.body.lines().any(|l| l.starts_with("    if:")),
            "publish waits for {name}, which has a job-level if: a skipped {name} would skip publishing"
        );
    }
}

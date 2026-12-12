//! The generated transport clients and the conformance vectors as release assets (FTR-017):
//! generated from the verifier contract by a pinned generator, labelled transport only, built in
//! the release and attached to it, and kept out of the product's build.

use std::path::Path;
use std::process::Command;

use sigillr_archtest::{read, repo_root, workspace_manifest};

/// The line generate.sh puts at the top of each client's README.
const TRANSPORT_ONLY: &str = "Transport only: this client makes the two lookups and fetches the instance document, and decodes the answers.";

const LANGS: [&str; 3] = ["go", "typescript", "python"];

/// The value of `key=` in clients/generator.lock.
fn lock(key: &str) -> Option<String> {
    read("clients/generator.lock")
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_owned))
}

/// `name@sha256:<64 lower-case hex>` with a tag in `name`.
fn digest_pinned(image: &str) -> bool {
    let Some((name, digest)) = image.split_once("@sha256:") else {
        return false;
    };
    name.rsplit('/').next().is_some_and(|n| n.contains(':'))
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// R-6: the generator image is pinned by tag and digest with its version recorded, each toolchain
/// image is digest-pinned and the TypeScript compiler is an exact version, the three configs and
/// the transport-only notice exist, and the scripts read the lock and the verifier contract only.
#[test]
fn client_generation_is_pinned_and_labelled() {
    let image = lock("image").expect("clients/generator.lock has image=");
    assert!(
        digest_pinned(&image),
        "image= is not tag and digest: {image}"
    );
    let version = lock("version").expect("clients/generator.lock has version=");
    let tag = image
        .split_once('@')
        .and_then(|(name, _)| name.rsplit_once(':'))
        .map(|(_, tag)| tag.trim_start_matches('v'))
        .unwrap_or_default();
    assert_eq!(tag, version, "version= is not the image's tag");
    assert!(
        image.contains("openapitools/openapi-generator-cli:"),
        "{image}"
    );
    for toolchain in ["go", "node", "python"] {
        let image = lock(toolchain).unwrap_or_else(|| panic!("generator.lock has no {toolchain}="));
        assert!(
            digest_pinned(&image),
            "{toolchain}= is not tag and digest: {image}"
        );
    }
    let ts = lock("typescript").expect("clients/generator.lock has typescript=");
    let parts: Vec<&str> = ts.split('.').collect();
    assert!(
        parts.len() == 3 && parts[0] == "5" && parts.iter().all(|p| p.parse::<u32>().is_ok()),
        "typescript= is not an exact 5.x version: {ts}"
    );
    for lang in LANGS {
        assert!(
            repo_root().join(format!("clients/{lang}.yaml")).is_file(),
            "clients/{lang}.yaml is missing"
        );
    }
    assert!(read("clients/TRANSPORT-ONLY.md").contains("Do not ship this client as a verifier"));

    let generate = read("scripts/clients/generate.sh");
    assert!(generate.contains("crates/sigillr-api/openapi-verifier.json"));
    assert!(
        !generate.contains("crates/sigillr-api/openapi.json"),
        "reads the merged contract"
    );
    assert!(
        generate.contains(TRANSPORT_ONLY),
        "generate.sh does not label the clients"
    );
    assert!(generate.contains("README-TRANSPORT-ONLY.md"));
    for script in ["generate.sh", "check-build.sh"] {
        let text = read(&format!("scripts/clients/{script}"));
        assert!(
            text.contains("clients/generator.lock"),
            "{script} does not read the lock"
        );
        assert!(text.contains("set -euo pipefail"), "{script}");
        // Every image comes from the lock: none is named in the script.
        assert!(
            !text.contains("docker.io/") && !text.contains("@sha256:"),
            "{script} names an image"
        );
    }
}

/// The jobs of release.yml: name and text, by indentation.
fn release_jobs() -> Vec<(String, String)> {
    let text = read(".github/workflows/release.yml");
    let mut jobs: Vec<(String, String)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if line.starts_with("jobs:") {
            in_jobs = true;
        } else if in_jobs
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && line.trim_end().ends_with(':')
        {
            jobs.push((line.trim().trim_end_matches(':').to_owned(), String::new()));
        } else if let Some((_, body)) = jobs.last_mut().filter(|_| in_jobs) {
            body.push_str(line);
            body.push('\n');
        }
    }
    jobs
}

fn job(name: &str) -> String {
    release_jobs()
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, b)| b)
        .unwrap_or_else(|| panic!("release.yml has no {name} job"))
}

fn needs(body: &str) -> Vec<String> {
    body.lines()
        .find_map(|l| l.strip_prefix("    needs:"))
        .map(|v| {
            v.trim()
                .trim_matches(['[', ']'])
                .split(',')
                .map(|s| s.trim().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// R-7: the release's `clients` job generates and checks the clients and uploads them and the
/// vectors as `sigillr-*` artifacts; the scan and publish jobs wait for it, and publish attaches
/// every downloaded artifact to the release.
#[test]
fn release_publishes_vectors_and_clients() {
    let clients = job("clients");
    assert!(
        needs(&clients).contains(&"ci-green".to_owned()),
        "clients waits for CI"
    );
    assert!(clients.contains("scripts/clients/generate.sh"));
    assert!(clients.contains("scripts/clients/check-build.sh"));
    assert!(
        clients.contains("conformance"),
        "the vectors are not packed"
    );
    for artifact in [
        "sigillr-client-go",
        "sigillr-client-typescript",
        "sigillr-client-python",
        "sigillr-conformance-vectors",
    ] {
        assert!(
            clients.contains(&format!("name: {artifact}\n")),
            "no artifact {artifact}"
        );
        assert!(
            clients.contains(&format!("dist/{artifact}.tar.gz")),
            "{artifact}"
        );
    }
    for downstream in ["artifact-scan", "publish"] {
        let body = job(downstream);
        assert!(
            needs(&body).contains(&"clients".to_owned()),
            "{downstream} does not need clients"
        );
        assert!(
            body.contains("pattern: sigillr-*"),
            "{downstream} does not download sigillr-*"
        );
    }
    let publish = job("publish");
    assert!(
        publish.contains("sigillr-conformance-vectors"),
        "publish does not check the vectors"
    );
    assert!(
        publish.contains("gh release upload") && publish.contains("artifacts/*"),
        "publish does not attach the artifacts"
    );
}

/// R-8: generating the clients adds nothing to the product's build: no Cargo manifest names a
/// generator or toolchain, `make ci` and `make no-c` do not run it, and the scripts use Docker
/// and no cargo.
#[test]
fn client_generation_adds_nothing_to_the_product_build() {
    let root = repo_root();
    let mut manifests = vec![workspace_manifest()];
    for entry in std::fs::read_dir(root.join("crates")).expect("crates/") {
        let m = entry.expect("an entry").path().join("Cargo.toml");
        if m.is_file() {
            manifests.push(m);
        }
    }
    assert!(manifests.len() > 10, "found the manifests");
    for m in &manifests {
        let text = std::fs::read_to_string(m)
            .expect("read a manifest")
            .to_lowercase();
        for tool in [
            "openapi-generator",
            "openapitools",
            "golang",
            "typescript",
            "python",
            "nodejs",
        ] {
            assert!(!text.contains(tool), "{} names {tool}", m.display());
        }
    }
    let makefile = read("Makefile");
    for target in ["ci", "no-c"] {
        let block: Vec<&str> = makefile
            .lines()
            .skip_while(|l| !l.starts_with(&format!("{target}:")))
            .take_while(|l| l.starts_with(&format!("{target}:")) || l.starts_with('\t'))
            .collect();
        assert!(!block.is_empty(), "no `{target}` target");
        let deps = block[0].split("##").next().unwrap_or_default();
        assert!(
            !deps.contains("clients"),
            "`make {target}` depends on clients"
        );
        assert!(
            !block
                .iter()
                .any(|l| l.contains("scripts/clients") || l.contains("$(MAKE) clients")),
            "`make {target}` runs the client generation"
        );
    }
    for script in ["generate.sh", "check-build.sh"] {
        let text = read(&format!("scripts/clients/{script}"));
        assert!(text.contains("docker run"), "{script} does not use docker");
        assert!(!text.contains("cargo"), "{script} uses cargo");
    }
}

fn run(script: &str, dir: &Path) -> std::process::Output {
    sigillr_testkit::tool::run_tool(
        Command::new(repo_root().join("scripts/clients").join(script)).arg(dir),
        sigillr_testkit::tool::PULL_TIMEOUT,
    )
    .unwrap_or_else(|e| panic!("run {script}: {e}"))
}

/// R-5: the three clients generate and build, each is labelled transport only, and generating
/// again gives the same bytes. It needs Docker and the network, so it runs only when
/// `SIGILLR_TEST_CLIENTS=1` is set and `docker` is installed (run it under `heavy docker`); the
/// release's `clients` job is the gate that always runs it.
#[test]
fn generated_clients_build_for_go_typescript_python() {
    if std::env::var_os("SIGILLR_TEST_CLIENTS").is_none_or(|v| v != "1") {
        eprintln!("skipped: set SIGILLR_TEST_CLIENTS=1 to generate the clients (needs Docker)");
        return;
    }
    if sigillr_testkit::tool::run_tool(
        Command::new("docker").arg("--version"),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .is_err()
    {
        eprintln!("skipped: docker is not installed");
        return;
    }
    let base = std::env::temp_dir().join(format!("sigillr-clients-{}", std::process::id()));
    let (a, b) = (base.join("a"), base.join("b"));
    let check = |out: std::process::Output, what: &str| {
        assert!(
            out.status.success(),
            "{what} failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    check(run("generate.sh", &a), "generate.sh");
    check(run("check-build.sh", &a), "check-build.sh");
    for lang in LANGS {
        let tree = a.join(lang);
        let readme = std::fs::read_to_string(tree.join("README.md")).expect("the README");
        assert!(
            readme.starts_with(TRANSPORT_ONLY),
            "{lang}: README is not labelled"
        );
        assert!(
            tree.join("README-TRANSPORT-ONLY.md").is_file(),
            "{lang}: no notice"
        );
    }
    check(run("generate.sh", &b), "generate.sh again");
    let diff = sigillr_testkit::tool::run_tool(
        Command::new("diff").arg("-r").arg(&a).arg(&b),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .expect("run diff");
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        diff.status.success(),
        "two generations differ:\n{}",
        String::from_utf8_lossy(&diff.stdout)
    );
}

#[cfg(unix)]
/// Every place in `v` where a keyword OpenAPI 3.0.3 lacks remains: `propertyNames`, `const`, a
/// `type` array, or `info.license.identifier`.
fn keywords_3_1(v: &serde_json::Value, at: &str, found: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, child) in m {
                let here = format!("{at}/{k}");
                if k == "propertyNames" || k == "const" || (k == "type" && child.is_array()) {
                    found.push(here.clone());
                }
                keywords_3_1(child, &here, found);
            }
        }
        serde_json::Value::Array(a) => {
            for (i, child) in a.iter().enumerate() {
                keywords_3_1(child, &format!("{at}/{i}"), found);
            }
        }
        _ => {}
    }
}

/// DEF-054 R-1: the 3.0.3 rewrite the client generators read leaves no keyword 3.0.3 lacks.
/// It needs bash and jq and is skipped where jq is missing. Like the release's clients job,
/// which runs the script on Linux only, it runs on Unix only: on Windows `bash` may resolve to
/// WSL's launcher, which has no distribution on the CI runner.
#[cfg(unix)]
#[test]
fn spec30_leaves_no_3_1_keyword() {
    let out = match sigillr_testkit::tool::run_tool(
        Command::new("bash")
            .arg("scripts/clients/spec30.sh")
            .arg("crates/sigillr-api/openapi-verifier.json")
            .current_dir(repo_root()),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    ) {
        Ok(out) if out.status.success() => out,
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr);
            if err.contains("jq") && err.contains("not found") {
                eprintln!("skipped: no jq");
                return;
            }
            panic!("spec30.sh failed: {err}");
        }
        Err(e) => {
            eprintln!("skipped: no bash: {e}");
            return;
        }
    };
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("spec30.sh prints JSON");
    assert_eq!(v["openapi"], "3.0.3");
    let mut found = Vec::new();
    keywords_3_1(&v, "", &mut found);
    if v.pointer("/info/license/identifier").is_some() {
        found.push("/info/license/identifier".into());
    }
    assert!(found.is_empty(), "3.1-only keywords left: {found:?}");
    // The check itself sees the keyword in the 3.1 contract.
    let raw: serde_json::Value =
        serde_json::from_str(&read("crates/sigillr-api/openapi-verifier.json"))
            .expect("the contract");
    let mut before = Vec::new();
    keywords_3_1(&raw, "", &mut before);
    assert!(
        before.iter().any(|p| p.ends_with("/propertyNames")),
        "the contract no longer has propertyNames: update this test's guard"
    );
}

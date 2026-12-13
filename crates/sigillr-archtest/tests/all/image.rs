//! The container image, its release jobs, its scan exceptions and the reference deployment (FEAT-023).

use sigillr_archtest::read;
use std::collections::BTreeMap;

struct Job {
    needs: Vec<String>,
    body: String,
}

/// The jobs of a workflow: name -> (`needs`, raw text), read by indentation (no YAML dependency).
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

fn job<'a>(jobs: &'a BTreeMap<String, Job>, name: &str) -> &'a Job {
    jobs.get(name)
        .unwrap_or_else(|| panic!("release.yml has no `{name}` job"))
}

/// The Dockerfile's instructions, comments dropped and `\` continuations joined.
fn instructions(text: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    for line in text.lines() {
        let t = line.trim();
        if cur.is_empty() && (t.is_empty() || t.starts_with('#')) {
            continue;
        }
        if let Some(head) = t.strip_suffix('\\') {
            cur.push_str(head.trim_end());
            cur.push(' ');
        } else {
            cur.push_str(t);
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The `--from` stage of a `COPY` instruction, whatever the order of its flags.
fn copy_from(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    if words.next() != Some("COPY") {
        return None;
    }
    words
        .take_while(|w| w.starts_with("--"))
        .find_map(|w| w.strip_prefix("--from="))
}

#[test]
fn copy_from_reads_the_flag_in_any_order() {
    assert_eq!(copy_from("COPY --from=bin /out/a /a"), Some("bin"));
    assert_eq!(
        copy_from("COPY --chmod=0755 --from=builder /out/a /a"),
        Some("builder")
    );
    assert_eq!(copy_from("COPY . ."), None);
    assert_eq!(copy_from("RUN --from=bin x"), None);
}

fn is_sha256_pin(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(_, d)| {
        d.len() == 64 && d.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    })
}

/// R-1 supporting (B-025, B-039). Every `FROM` of an image is pinned by digest and none says
/// `latest`; the last stage runs as a numeric non-root user; `ENTRYPOINT` is exec form; the
/// dependency and binary builds are `--locked`.
#[test]
fn dockerfile_is_hardened() {
    let text = read("Dockerfile");
    let ins = instructions(&text);
    let mut stages: Vec<String> = vec![];
    let mut last_stage_start = 0;
    for (i, l) in ins.iter().enumerate() {
        let words: Vec<&str> = l.split_whitespace().collect();
        if !words
            .first()
            .is_some_and(|w| w.eq_ignore_ascii_case("FROM"))
        {
            continue;
        }
        last_stage_start = i;
        let image = words
            .iter()
            .skip(1)
            .find(|w| !w.starts_with("--"))
            .expect("FROM names an image");
        assert!(
            !image.to_ascii_lowercase().contains(":latest"),
            "`{l}` uses a latest tag"
        );
        // `${BIN}` names one of the stages, chosen by a build argument.
        if !stages.iter().any(|s| s == image) && *image != "scratch" && *image != "${BIN}" {
            assert!(is_sha256_pin(image), "`{l}` is not pinned by @sha256:");
        }
        if let Some(pos) = words.iter().position(|w| w.eq_ignore_ascii_case("AS")) {
            stages.push(words[pos + 1].to_string());
        }
    }
    assert!(stages.len() >= 2, "expected a multi-stage Dockerfile");
    let last = &ins[last_stage_start..];
    let user = last
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("USER "))
        .expect("the last stage sets USER");
    let uid = user.trim().split(':').next().expect("uid");
    let uid: u32 = uid
        .parse()
        .unwrap_or_else(|_| panic!("USER `{user}` is not numeric"));
    assert_ne!(uid, 0, "the last stage runs as root");
    let entry = last
        .iter()
        .find_map(|l| l.strip_prefix("ENTRYPOINT "))
        .expect("the last stage sets ENTRYPOINT");
    assert!(
        entry.trim_start().starts_with('['),
        "ENTRYPOINT is not exec form: {entry}"
    );
    for step in ["cargo chef cook", "cargo build"] {
        let l = ins
            .iter()
            .find(|l| l.contains(step))
            .unwrap_or_else(|| panic!("no `{step}` step"));
        assert!(l.contains("--locked"), "`{step}` does not run --locked");
    }
}

/// R-1 supporting (B-020). The `image` job waits for `ci-green` and builds the commit it was
/// triggered on (no other ref is checked out).
#[test]
fn release_workflow_builds_image_from_tag_commit() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let image = job(&jobs, "image");
    assert!(
        image.needs.iter().any(|n| n == "ci-green"),
        "image does not need ci-green"
    );
    assert!(
        !image.body.lines().any(|l| l.trim().starts_with("ref:")),
        "image checks out another ref"
    );
    assert!(
        image.body.contains("docker/build-push-action@")
            && image
                .body
                .contains("outputs: type=oci,dest=sigillr-image.tar"),
        "image does not build the OCI archive"
    );
    assert!(
        image.body.contains("REVISION=${{ github.sha }}"),
        "image does not label the revision"
    );
}

/// R-2 (B-023, B-041, B-043, B-050, B-051). `image-scan` runs Trivy over the image archive
/// (HIGH,CRITICAL, fixable only, failing the job, the recorded exceptions only) and runs in a dry
/// run; `publish-image` needs the scan and the smoke test, is skipped unless a tag was pushed,
/// pushes the scanned archive and attests it; every image job has a timeout; image-scan.yml scans
/// the published image weekly and on a Dockerfile, lockfile or exception change.
/// FTR-014 R-2: the release runs the PowerShell quickstart on the built image, on Windows runs the
/// preflight under both PowerShells, and `publish-image` waits for both.
#[test]
fn release_runs_powershell_quickstart() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let ps = job(&jobs, "quickstart-powershell");
    assert!(
        ps.needs.iter().any(|n| n == "image"),
        "quickstart-powershell does not need image"
    );
    assert!(
        ps.body
            .contains("SIGILLR_QUICKSTART_TEST_SHELL=pwsh scripts/quickstart-test.sh sigillr:ci"),
        "quickstart-powershell does not run the quickstart test under pwsh"
    );
    assert!(
        ps.body.contains("pwsh --version"),
        "quickstart-powershell does not print the PowerShell version first"
    );
    let windows = job(&jobs, "quickstart-windows-preflight");
    for needle in [
        "runs-on: windows-2025",
        "shell: pwsh",
        "shell: powershell",
        "scripts/quickstart-windows-check.ps1",
    ] {
        assert!(
            windows.body.contains(needle),
            "quickstart-windows-preflight lacks `{needle}`"
        );
    }
    let publish = job(&jobs, "publish-image");
    for need in ["quickstart-powershell", "quickstart-windows-preflight"] {
        assert!(
            publish.needs.iter().any(|n| n == need),
            "publish-image does not need {need}"
        );
    }
}

#[test]
fn release_workflow_scans_image_before_push() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let scan = job(&jobs, "image-scan");
    for needle in [
        "aquasecurity/trivy-action@",
        "scan-type: image",
        "input: sigillr-image-oci",
        "severity: HIGH,CRITICAL",
        "ignore-unfixed: true",
        "exit-code: \"1\"",
        "trivyignores: .trivyignore.yaml",
    ] {
        assert!(scan.body.contains(needle), "image-scan lacks `{needle}`");
    }
    assert!(
        !scan.body.contains("dry_run") && !scan.body.contains("    if:"),
        "image-scan must run in a dry run too"
    );
    let publish = job(&jobs, "publish-image");
    for need in [
        "image-scan",
        "image-smoke",
        "quickstart",
        "quickstart-powershell",
        "quickstart-windows-preflight",
    ] {
        assert!(
            publish.needs.iter().any(|n| n == need),
            "publish-image does not need {need}"
        );
    }
    assert!(
        publish
            .body
            .contains("    if: ${{ github.event_name == 'push' }}"),
        "publish-image is not skipped outside a tag push"
    );
    assert!(
        publish.body.contains("oci-archive:sigillr-image.tar"),
        "publish-image does not push the scanned archive"
    );
    assert!(
        publish.body.contains("actions/attest-build-provenance@")
            && publish.body.contains("push-to-registry: true"),
        "publish-image does not attest the image in the registry"
    );
    for name in [
        "image",
        "image-scan",
        "image-scan-selftest",
        "image-smoke",
        "publish-image",
    ] {
        assert!(
            job(&jobs, name).body.contains("    timeout-minutes:"),
            "job `{name}` has no timeout"
        );
    }
    let selftest = job(&jobs, "image-scan-selftest");
    assert!(selftest.body.contains("scripts/image-scan-selftest.sh"));
    assert!(selftest.body.contains("inputs.scan_selftest"));

    let weekly = read(".github/workflows/image-scan.yml");
    for needle in [
        "schedule:",
        "cron:",
        "workflow_dispatch:",
        "- Dockerfile",
        "- Cargo.lock",
        "- .trivyignore.yaml",
        "aquasecurity/trivy-action@",
        "scan-type: image",
        "severity: HIGH,CRITICAL",
        "ignore-unfixed: true",
        "exit-code: \"1\"",
        "trivyignores: .trivyignore.yaml",
        "timeout-minutes:",
    ] {
        assert!(weekly.contains(needle), "image-scan.yml lacks `{needle}`");
    }
    assert!(
        !weekly.contains("build-push-action") && !weekly.contains("docker build"),
        "image-scan.yml must not rebuild the image"
    );
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_date(s: &str) -> Option<i64> {
    let s = s.trim().trim_matches(['"', '\'']);
    let date = s.get(..10)?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then(|| days_from_civil(y, m, d))
}

/// Longest life of a recorded exception, in days (placeholder pending Q-40).
const MAX_EXCEPTION_DAYS: i64 = 90;

/// R-2 supporting. Every `.trivyignore.yaml` entry names its `id`, says why in `statement`, and
/// expires (`expired_at`) no more than 90 days from today.
#[test]
fn trivy_exceptions_are_recorded() {
    let text = read(".trivyignore.yaml");
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs() as i64
        / 86_400;
    let mut entries: Vec<BTreeMap<String, String>> = vec![];
    let mut in_vulns = false;
    for line in text.lines() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('-') {
            in_vulns = line.starts_with("vulnerabilities:");
            continue;
        }
        if !in_vulns {
            continue;
        }
        let t = line.trim_start();
        let kv = if let Some(rest) = t.strip_prefix("- ") {
            entries.push(BTreeMap::new());
            rest
        } else {
            t
        };
        if let (Some(entry), Some((k, v))) = (entries.last_mut(), kv.split_once(':')) {
            entry.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    for e in &entries {
        let id = e.get("id").filter(|v| !v.is_empty());
        let id = id.unwrap_or_else(|| panic!("an exception has no id: {e:?}"));
        assert!(
            e.get("statement")
                .is_some_and(|v| !v.trim_matches(['"', '\'']).is_empty()),
            "exception {id} has no statement"
        );
        let expiry = e
            .get("expired_at")
            .and_then(|v| parse_date(v))
            .unwrap_or_else(|| panic!("exception {id} has no valid expired_at"));
        assert!(
            expiry - today <= MAX_EXCEPTION_DAYS,
            "exception {id} expires more than {MAX_EXCEPTION_DAYS} days out"
        );
    }
}

/// The YAML documents of every manifest under `deploy/k8s`: (path, document text).
fn k8s_docs() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).expect("deploy/k8s") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "yaml") {
                out.push(p);
            }
        }
    }
    let root = sigillr_archtest::repo_root();
    let mut files = vec![];
    walk(&root.join("deploy/k8s"), &mut files);
    files.sort();
    let mut out = vec![];
    for p in files {
        let rel = p
            .strip_prefix(&root)
            .expect("under the repository")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&p).expect("manifest");
        for doc in text.split("\n---\n") {
            out.push((rel.clone(), doc.to_string()));
        }
    }
    out
}

fn kind_of(doc: &str) -> Option<&str> {
    doc.lines()
        .find_map(|l| l.strip_prefix("kind: "))
        .map(str::trim)
}

/// Pending Q-15, R-1 supporting (B-037, B-045, B-046, B-062, B-063). Every workload under
/// `deploy/k8s` sets CPU and memory requests and a memory limit, runs non-root on a read-only root
/// with no capabilities and no privilege escalation; every Deployment has a readiness probe;
/// sigillr's own workloads use the `IMAGE_TAG` sentinel and any other image is pinned by digest; the
/// sigillr Service has one port; the Secrets example holds no value.
#[test]
fn k8s_manifests_meet_baseline() {
    let docs = k8s_docs();
    let mut workloads = 0;
    for (path, doc) in &docs {
        let Some(kind) = kind_of(doc) else { continue };
        let name = doc
            .lines()
            .find_map(|l| l.strip_prefix("  name: "))
            .unwrap_or("?")
            .trim();
        let what = format!("{path}: {kind} {name}");
        if matches!(kind, "Deployment" | "Job" | "StatefulSet" | "DaemonSet") {
            workloads += 1;
            let req = doc
                .split("requests:")
                .nth(1)
                .unwrap_or_else(|| panic!("{what} sets no resource requests"));
            let req: String = req.lines().take(3).collect::<Vec<_>>().join("\n");
            assert!(
                req.contains("cpu:") && req.contains("memory:"),
                "{what} lacks a cpu or memory request"
            );
            let lim = doc
                .split("limits:")
                .nth(1)
                .unwrap_or_else(|| panic!("{what} sets no resource limits"));
            assert!(
                lim.lines().take(3).any(|l| l.contains("memory:")),
                "{what} lacks a memory limit"
            );
            for needle in [
                "runAsNonRoot: true",
                "readOnlyRootFilesystem: true",
                "allowPrivilegeEscalation: false",
                "drop: [\"ALL\"]",
                "type: RuntimeDefault",
            ] {
                assert!(doc.contains(needle), "{what} lacks `{needle}`");
            }
            if kind == "Deployment" {
                assert!(
                    doc.contains("readinessProbe:"),
                    "{what} has no readiness probe"
                );
            }
            for image in doc.lines().filter_map(|l| l.trim().strip_prefix("image: ")) {
                let image = image.trim();
                if image.starts_with("ghcr.io/startr-trade/sigillr") {
                    assert_eq!(
                        image, "ghcr.io/startr-trade/sigillr:IMAGE_TAG",
                        "{what} does not use the IMAGE_TAG sentinel"
                    );
                } else {
                    // DEF-027 T13: the public instance's OpenBao is the other foreign image;
                    // FTR-026: the audit store (versitygw); MNT-008: the namespace's otel-lgtm.
                    assert!(
                        path.starts_with("deploy/k8s/dev/")
                            || path.starts_with("deploy/k8s/openbao/")
                            || path.starts_with("deploy/k8s/audit-store/")
                            || path.starts_with("deploy/k8s/observability/"),
                        "{what} runs a foreign image outside dev/, openbao/, audit-store/ and observability/"
                    );
                    assert!(is_sha256_pin(image), "{what}: `{image}` is not pinned");
                }
            }
        }
        if kind == "Service" && name == "sigillr" {
            assert_eq!(
                doc.matches("targetPort:").count(),
                1,
                "{what} must have exactly one port (B-037)"
            );
        }
        if kind == "Secret" {
            assert_eq!(
                path, "deploy/k8s/secrets.example.yaml",
                "{what}: Secrets live only in the example, never with values"
            );
            let values = doc
                .split_once("stringData:")
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("{what} has no stringData"));
            for l in values.lines().filter(|l| !l.trim_start().starts_with('#')) {
                if let Some((_, v)) = l.split_once(':') {
                    assert_eq!(v.trim(), "\"\"", "{what} holds a value: {l}");
                }
            }
        }
    }
    assert!(
        workloads >= 3,
        "expected the Deployment, the Job and the dev PostgreSQL"
    );

    // MNT-006 T12: PostgreSQL admits only Sigillr's pods. The NetworkPolicy sigillr-postgres, in
    // deploy/k8s/networkpolicy.yaml, selects the development PostgreSQL's pods and admits, on
    // 5432 only, the server, migrate and registry-init pods by the labels their manifests carry;
    // the module applies it; the development PostgreSQL authenticates with SCRAM-SHA-256.
    let policies: Vec<&(String, String)> = docs
        .iter()
        // Selected by name: OpenBao (DEF-027), the audit store (FTR-026) and otel-lgtm (MNT-008)
        // have policies of their own.
        .filter(|(_, d)| {
            kind_of(d) == Some("NetworkPolicy")
                && d.lines().any(|l| l == "  name: sigillr-postgres")
        })
        .collect();
    assert_eq!(
        policies.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>(),
        ["deploy/k8s/networkpolicy.yaml"],
        "one NetworkPolicy sigillr-postgres, in deploy/k8s/networkpolicy.yaml"
    );
    let policy = &policies[0].1;
    let collapsed: String = policy
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(str::trim)
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        collapsed.contains(
            "podSelector: matchLabels: app.kubernetes.io/name: postgres policyTypes: [\"Ingress\"]"
        ),
        "the policy selects the development PostgreSQL's pods, for ingress: {collapsed}"
    );
    assert!(
        collapsed.contains("ports: - { protocol: TCP, port: 5432 }"),
        "the policy admits 5432 only: {collapsed}"
    );
    let admitted: Vec<&str> = collapsed
        .split("app.kubernetes.io/component: ")
        .skip(1)
        .filter_map(|r| r.split_whitespace().next())
        .collect();
    assert_eq!(
        admitted,
        ["server", "migrate", "registry-init"],
        "the policy admits exactly the server, migrate and registry-init pods"
    );
    assert_eq!(
        collapsed.matches("app.kubernetes.io/name: sigillr").count(),
        4,
        "the policy's own label and each admitted selector name sigillr: {collapsed}"
    );
    for component in admitted {
        let label = format!(
            "labels: app.kubernetes.io/name: sigillr app.kubernetes.io/component: {component}"
        );
        assert!(
            docs.iter().any(|(_, d)| {
                matches!(kind_of(d), Some("Deployment" | "Job"))
                    && d.lines()
                        .map(str::trim)
                        .collect::<Vec<_>>()
                        .join(" ")
                        .contains(&label)
            }),
            "no workload's pods carry the labels the policy admits for {component}"
        );
    }
    let dev_pg = docs
        .iter()
        .find(|(p, d)| p == "deploy/k8s/dev/postgres.yaml" && kind_of(d) == Some("Deployment"))
        .map(|(_, d)| d)
        .expect("the development PostgreSQL");
    assert!(
        dev_pg.contains("app.kubernetes.io/name: postgres"),
        "the development PostgreSQL's pods carry the label the policy selects"
    );
    for needle in [
        "password_encryption=scram-sha-256",
        "{ name: POSTGRES_HOST_AUTH_METHOD, value: scram-sha-256 }",
    ] {
        assert!(
            dev_pg.contains(needle),
            "the development PostgreSQL lacks `{needle}`"
        );
    }
    let module = read("deploy/tofu/modules/sigillr/main.tf");
    assert!(
        module.contains("networkpolicy.yaml")
            && module.contains("resource \"kubernetes_manifest\" \"networkpolicy\""),
        "the module applies deploy/k8s/networkpolicy.yaml"
    );
    assert!(
        tf_variable(
            &read("deploy/tofu/modules/sigillr/variables.tf"),
            "database_pod_labels"
        )
        .is_some(),
        "the module takes database_pod_labels for an operator's own database pods"
    );

    // FEAT-023 T15: the registry-init Job is development only, and the module applies it only
    // under the development switch.
    let inits: Vec<&String> = docs
        .iter()
        .filter(|(_, d)| {
            kind_of(d) == Some("Job") && d.contains("app.kubernetes.io/component: registry-init")
        })
        .map(|(p, _)| p)
        .collect();
    assert_eq!(
        inits,
        ["deploy/k8s/dev/registry-init.yaml"],
        "the registry-init Job must be in deploy/k8s/dev/ only"
    );
    let main = std::fs::read_to_string(
        sigillr_archtest::repo_root().join("deploy/tofu/modules/sigillr/main.tf"),
    )
    .expect("main.tf");
    let refs: Vec<&str> = main
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && l.contains("registry-init"))
        .collect();
    assert!(
        !refs.is_empty() && refs.iter().all(|l| l.contains("if var.dev_postgres")),
        "the module must name dev/registry-init only under `if var.dev_postgres`: {refs:?}"
    );

    // FEAT-023 T15, T16, amended by FTR-008: the migration Job holds no key. It mounts no Secret
    // key other than the two database addresses, reads only ConfigMap sigillr-sync (never the
    // server's, so no SIGILLR_REGISTRY_PATH), and its only claim is its own copy's, never the
    // server's volume.
    let find = |path: &str| {
        docs.iter()
            .find(|(p, _)| p == path)
            .map(|(_, d)| d.as_str())
            .unwrap_or_else(|| panic!("{path} is missing"))
    };
    let migrate = find("deploy/k8s/migrate-job.yaml");
    let volumes = migrate.split("\n      volumes:").nth(1).unwrap_or("");
    assert!(
        !migrate.contains("envFrom:"),
        "the migration Job uses envFrom"
    );
    let claims: Vec<&str> = migrate
        .lines()
        .filter_map(|l| l.split_once("claimName:"))
        .map(|(_, c)| c.trim())
        .collect();
    assert_eq!(
        claims,
        ["sigillr-migrate-copy"],
        "the migration Job's only claim is its own copy's, never sigillr-registry"
    );
    assert_eq!(
        volumes.matches("persistentVolumeClaim:").count(),
        1,
        "the migration Job mounts one claim"
    );
    assert!(
        !migrate.contains("sigillr-registry"),
        "the migration Job names the server's volume"
    );
    assert_eq!(
        volumes.matches("secret:").count(),
        volumes.matches("items:").count(),
        "the migration Job mounts a whole Secret"
    );
    let secret_keys: Vec<&str> = volumes
        .split("\n        - name: ")
        .filter(|v| v.contains("secret:"))
        .flat_map(|v| v.lines())
        .filter_map(|l| l.split_once("key: "))
        .map(|(_, k)| k.split([',', ' ', '}']).next().unwrap_or(""))
        .collect();
    assert_eq!(
        secret_keys,
        ["SIGILLR_INDEX_DATABASE_URL", "SIGILLR_PRIVATE_DATABASE_URL"],
        "the migration Job mounts a Secret key other than the two database addresses"
    );
    assert!(
        !migrate.contains("secretKeyRef"),
        "the migration Job reads a Secret into env"
    );
    // MNT-004: exactly the four database TLS keys come from ConfigMap sigillr, where the operator
    // (or the OpenTofu module) sets TLS once for every process; each optional, as they are
    // unset while TLS is off. Every other key comes from sigillr-sync.
    const TLS_KEYS: [&str; 4] = [
        "SIGILLR_INDEX_DATABASE_TLS",
        "SIGILLR_INDEX_DATABASE_CA_FILE",
        "SIGILLR_PRIVATE_DATABASE_TLS",
        "SIGILLR_PRIVATE_DATABASE_CA_FILE",
    ];
    let map_refs: Vec<(&str, &str)> = migrate
        .lines()
        .filter_map(|l| l.split_once("configMapKeyRef: { name: "))
        .map(|(_, r)| {
            let name = r.split([',', ' ']).next().unwrap_or("");
            let key = r
                .split_once("key: ")
                .map_or("", |(_, k)| k.split([',', ' ', '}']).next().unwrap_or(""));
            (name, key)
        })
        .collect();
    assert_eq!(map_refs.len(), migrate.matches("configMapKeyRef").count());
    for (name, key) in &map_refs {
        assert!(
            *name == "sigillr-sync" || (*name == "sigillr" && TLS_KEYS.contains(key)),
            "configMapKeyRef names a ConfigMap other than sigillr-sync: {name} {key}"
        );
    }
    let from_sigillr: Vec<&str> = map_refs
        .iter()
        .filter(|(n, _)| *n == "sigillr")
        .map(|(_, k)| *k)
        .collect();
    assert_eq!(from_sigillr, TLS_KEYS, "the four MNT-004 keys, each once");
    for line in migrate
        .lines()
        .filter(|l| l.contains("configMapKeyRef: { name: sigillr,"))
    {
        assert!(
            line.contains("optional: true"),
            "an MNT-004 key that is not optional: {line}"
        );
    }
    let map_vols: Vec<&str> = volumes
        .split("configMap:")
        .skip(1)
        .filter_map(|v| v.lines().find_map(|l| l.trim().strip_prefix("name: ")))
        .collect();
    // MNT-004: and the database's CA certificate (public), optional, read only with verify-full.
    assert_eq!(
        map_vols,
        ["sigillr-sync", "sigillr-db-ca"],
        "the Job's configMap volumes"
    );
    let db_ca = volumes
        .split("configMap:")
        .find(|v| v.contains("name: sigillr-db-ca"))
        .expect("the CA volume");
    assert!(
        db_ca.lines().take(3).any(|l| l.trim() == "optional: true"),
        "the CA ConfigMap volume is optional"
    );
    for needle in [
        "runAsNonRoot: true",
        "runAsUser: 65532",
        "runAsGroup: 65532",
        "fsGroup: 65532",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "drop: [\"ALL\"]",
        "automountServiceAccountToken: false",
    ] {
        assert!(
            migrate.contains(needle),
            "the migration Job lost `{needle}`"
        );
    }
    for path in [
        "deploy/k8s/deployment.yaml",
        "deploy/k8s/dev/registry-init.yaml",
    ] {
        assert!(
            !find(path).contains("sigillr-migrate-copy"),
            "{path} names the migration Job's claim"
        );
    }
    let pvc = find("deploy/k8s/migrate-pvc.yaml");
    assert!(
        pvc.contains("kind: PersistentVolumeClaim") && pvc.contains("name: sigillr-migrate-copy")
    );
    assert!(
        pvc.contains("accessModes: [ReadWriteOnce]"),
        "the copy's claim is ReadWriteOnce"
    );
    for word in ["volumeName", "selector", "dataSource"] {
        assert!(
            !pvc.contains(word),
            "the copy's claim has a {word}: it could bind another volume"
        );
    }
    let sync = find("deploy/k8s/sync-configmap.yaml");
    let data_keys: Vec<&str> = sync
        .split("\ndata:\n")
        .nth(1)
        .unwrap_or("")
        .lines()
        .filter(|l| l.starts_with("  ") && !l.trim_start().starts_with('#'))
        .filter_map(|l| l.trim().split_once(':').map(|(k, _)| k))
        .collect();
    assert_eq!(
        data_keys,
        [
            "SIGILLR_SYNC_UPSTREAM",
            "SIGILLR_SYNC_INSTANCE",
            "SIGILLR_SYNC_CONNECT_TO",
            "allowed_signers",
            "ca.pem"
        ],
        "sigillr-sync holds exactly the five public keys"
    );
    for k in &data_keys {
        let up = k.to_ascii_uppercase();
        for bad in ["KEY", "SIGNING", "SECRET", "REGISTRY_PATH"] {
            assert!(!up.contains(bad), "sigillr-sync key `{k}` looks secret");
        }
    }
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).expect("create dir");
    for e in std::fs::read_dir(from).expect("read dir") {
        let e = e.expect("entry");
        let name = e.file_name();
        if name == ".terraform" || name.to_string_lossy().contains(".tfstate") {
            continue;
        }
        let p = e.path();
        if p.is_dir() {
            copy_dir(&p, &to.join(name));
        } else {
            std::fs::copy(&p, to.join(name)).expect("copy file");
        }
    }
}

/// The OpenTofu roots `tofu validate` checks.
const TOFU_ROOTS: &[&str] = &[
    "tofu/modules/sigillr",
    "tofu/envs/kind",
    "tofu/envs/example",
];

/// DEF-029 R-1. The OpenTofu tests share one provider cache; every `tofu` command of a test runs
/// under an exclusive file lock on that cache, so runs on one cache go one after the other.
mod tofu_cache {
    use std::path::{Path, PathBuf};
    use std::process::Output;

    /// `$TF_PLUGIN_CACHE_DIR`, or `~/.cache/sigillr-tofu-plugins`; the folder is created.
    pub fn plugin_cache() -> PathBuf {
        let cache = std::env::var("TF_PLUGIN_CACHE_DIR").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            format!("{home}/.cache/sigillr-tofu-plugins")
        });
        std::fs::create_dir_all(&cache).expect("plugin cache dir");
        PathBuf::from(cache)
    }

    /// Holds the cache lock until dropped (or until the process ends).
    pub struct CacheLock(#[allow(dead_code)] std::fs::File);

    /// Takes the exclusive lock on `<cache>/.sigillr-archtest.lock`, waiting for its holder.
    pub fn lock_cache(cache: &Path) -> CacheLock {
        let path = cache.join(".sigillr-archtest.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("cannot create the lock file in {}: {e}", cache.display()));
        file.lock().expect("lock the plugin cache");
        CacheLock(file)
    }

    /// The one place `tofu` is started by these tests; the caller holds the cache lock.
    pub fn run_tofu(
        tofu: &str,
        cache: &Path,
        dir: &Path,
        args: &[&str],
        _lock: &CacheLock,
    ) -> Output {
        // `init` may download providers; the other commands are bounded as well, so a hung
        // `tofu` ends its run, releases the lock and fails the test naming the program
        let timeout = if args.first() == Some(&"init") {
            sigillr_testkit::tool::PULL_TIMEOUT
        } else {
            std::time::Duration::from_secs(300)
        };
        sigillr_testkit::tool::run_tool(
            std::process::Command::new(tofu)
                .arg(format!("-chdir={}", dir.display()))
                .args(args)
                .env("TF_PLUGIN_CACHE_DIR", cache)
                .env("TF_IN_AUTOMATION", "1"),
            timeout,
        )
        .expect("run tofu")
    }
}

/// DEF-029 R-1. Two threads, each taking the lock and running a stand-in program three times on
/// one cache folder, never have a run of the program start while the other's is going.
#[cfg(unix)]
#[test]
fn tofu_runs_on_one_cache_never_overlap() {
    use std::os::unix::fs::PermissionsExt;
    let base = std::env::temp_dir().join(format!("sigillr-tofu-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let cache = base.join("cache");
    std::fs::create_dir_all(&cache).expect("scratch cache");
    let program = base.join("fake-tofu");
    std::fs::write(
        &program,
        "#!/bin/sh\nL=\"$(dirname \"$0\")/log\"\necho start >>\"$L\"\nsleep 0.3\necho end >>\"$L\"\n",
    )
    .expect("write stand-in");
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let program = program.display().to_string();
    let threads: Vec<_> = (0..2)
        .map(|_| {
            let (program, cache, base) = (program.clone(), cache.clone(), base.clone());
            std::thread::spawn(move || {
                let lock = tofu_cache::lock_cache(&cache);
                for _ in 0..3 {
                    let out = tofu_cache::run_tofu(&program, &cache, &base, &["init"], &lock);
                    assert!(out.status.success(), "stand-in failed");
                }
            })
        })
        .collect();
    for t in threads {
        t.join().expect("thread");
    }
    let log = std::fs::read_to_string(base.join("log")).expect("log");
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 12, "log: {lines:?}");
    for pair in lines.chunks(2) {
        assert_eq!(pair, ["start", "end"], "runs overlapped: {lines:?}");
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// DEF-029 R-1. What is wrong with how `text` (the source of this file) starts `tofu`: a test of
/// the two that run OpenTofu without `lock_cache(` before its first `run_tofu(`, or a `tofu` start
/// outside `run_tofu` that is not the `version` probe.
fn tofu_lock_gaps(text: &str) -> Vec<String> {
    let mut gaps = Vec::new();
    for name in [
        "tofu_module_validates",
        "module_refuses_high_value_keys_without_state_encryption",
    ] {
        let Some(start) = text.find(&format!("\nfn {name}(")) else {
            gaps.push(format!("{name}: not found"));
            continue;
        };
        let body = &text[start + 1..];
        let body = &body[..body.find("\n}\n").unwrap_or(body.len())];
        match (body.find("lock_cache("), body.find("run_tofu(")) {
            (Some(l), Some(r)) if l < r => {}
            _ => gaps.push(format!("{name}: no lock_cache( before its first run_tofu(")),
        }
    }
    let inner = text
        .find("pub fn run_tofu(")
        .map(|s| s..text[s..].find("\n    }\n").map_or(text.len(), |e| s + e));
    // Kept apart from the paren so that this scan does not match its own patterns.
    const NEW: &str = "Command::new";
    for pat in [format!("{NEW}(&tofu)"), format!("{NEW}(\"tofu\")")] {
        for (at, _) in text.match_indices(pat.as_str()) {
            if inner.as_ref().is_some_and(|r| r.contains(&at)) {
                continue;
            }
            let after: String = text[at..].chars().take(80).collect();
            if !after.contains(".arg(\"version\")") {
                gaps.push(format!("a tofu start outside run_tofu: {after:?}"));
            }
        }
    }
    gaps
}

/// DEF-029 R-1. Both tests that run OpenTofu take the cache lock before their first `tofu`
/// command, and no other `tofu` start but the `version` probes exists.
#[test]
fn tofu_tests_take_the_cache_lock() {
    // `§` keeps the samples from matching the scan of this file; it is removed here.
    let sample = |s: &str| s.replace('§', "");
    let good = sample(
        "\nfn tofu_module§_validates() {\n    let lock = lock_cache(&c);\n    run_tofu(a);\n}\n\
         fn module_refuses_high_value_keys_without_state_encryption() {\n    lock_cache(&c);\n    run_tofu(a);\n}\n",
    );
    assert!(
        tofu_lock_gaps(&good).is_empty(),
        "{:?}",
        tofu_lock_gaps(&good)
    );
    let unlocked = good.replace(
        "lock_cache(&c);\n    run_tofu(a);\n}\nfn module",
        "run_tofu(a);\n}\nfn module",
    );
    assert!(
        tofu_lock_gaps(&unlocked)
            .iter()
            .any(|g| g.contains("tofu_module_validates")),
        "a test body without the lock call was not found: {:?}",
        tofu_lock_gaps(&unlocked)
    );
    let stray = format!("{good}\nfn x() {{ std::process::Command::new§(&tofu).arg(\"init\"); }}\n");
    let stray = sample(&stray);
    assert!(
        tofu_lock_gaps(&stray)
            .iter()
            .any(|g| g.contains("outside run_tofu")),
        "a start outside run_tofu was not found: {:?}",
        tofu_lock_gaps(&stray)
    );
    let text = std::fs::read_to_string(
        sigillr_archtest::repo_root().join("crates/sigillr-archtest/tests/all/image.rs"),
    )
    .expect("read image.rs");
    let gaps = tofu_lock_gaps(&text);
    assert!(
        gaps.is_empty(),
        "image.rs does not take the cache lock: {gaps:?}"
    );
}

/// Pending Q-15, R-1 supporting (B-012). `tofu validate` passes for the module and each env. Runs
/// only when `tofu` is on PATH (set `$TOFU` to use another binary), on a copy of `deploy/` so no
/// `.terraform` or lock file lands in the repository; providers are cached in
/// `$TF_PLUGIN_CACHE_DIR` (default `~/.cache/sigillr-tofu-plugins`).
#[test]
fn tofu_module_validates() {
    let tofu = std::env::var("TOFU").unwrap_or_else(|_| "tofu".to_string());
    if sigillr_testkit::tool::run_tool(
        std::process::Command::new(&tofu).arg("version"),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .is_err()
    {
        println!("tofu_module_validates: skipped, `{tofu}` is not on PATH");
        return;
    }
    let work = std::env::temp_dir().join(format!("sigillr-tofu-validate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    copy_dir(&sigillr_archtest::repo_root().join("deploy"), &work);
    let cache = tofu_cache::plugin_cache();
    let lock = tofu_cache::lock_cache(&cache);
    for root in TOFU_ROOTS {
        let dir = work.join(root);
        for args in [
            &["init", "-backend=false", "-input=false", "-no-color"][..],
            &["validate", "-no-color"][..],
        ] {
            let out = tofu_cache::run_tofu(&tofu, &cache, &dir, args, &lock);
            assert!(
                out.status.success(),
                "tofu {} failed in deploy/{root}:\n{}{}",
                args[0],
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&work);
}

/// The body of `variable "<name>" { … }` in a `.tf` file (up to the closing `}` at column 0).
fn tf_variable<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("variable \"{name}\" {{"))?;
    let body = &text[start..];
    let end = body.find("\n}").map_or(body.len(), |e| e + 2);
    Some(&body[..end])
}

/// R-3. The module takes `public_origin` and `login_origin` with no default, writes them as
/// `SIGILLR_PUBLIC_ORIGIN` and `SIGILLR_CERT_ORIGIN`, mounts both TLS Secrets and outputs both
/// names; no module default names an instance, domain or upstream; `envs/example` names no host
/// outside `example.org`.
#[test]
fn tofu_module_takes_both_origins() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    for name in ["public_origin", "login_origin", "image_tag"] {
        let body =
            tf_variable(&vars, name).unwrap_or_else(|| panic!("the module lacks variable {name}"));
        assert!(
            !body.lines().any(|l| l.trim_start().starts_with("default")),
            "variable {name} must have no default"
        );
    }
    let op = sigillr_archtest::public_instance().1;
    for l in vars
        .lines()
        .filter(|l| l.trim_start().starts_with("default"))
    {
        assert!(
            !l.contains("://") && !l.contains(&op) && !l.contains(".dev") && !l.contains(".org"),
            "a module default names an instance, domain or upstream: {l}"
        );
    }
    for name in ["tls_secret_name", "login_tls_secret_name"] {
        assert!(
            tf_variable(&vars, name).is_some(),
            "the module lacks variable {name}"
        );
    }
    let main = read("deploy/tofu/modules/sigillr/main.tf");
    assert!(main.contains("SIGILLR_PUBLIC_ORIGIN = var.public_origin"));
    assert!(main.contains("SIGILLR_CERT_ORIGIN   = var.login_origin"));
    assert!(
        main.contains("${var.tls_secret_name}") && main.contains("${var.login_tls_secret_name}")
    );
    let outputs = read("deploy/tofu/modules/sigillr/outputs.tf");
    assert!(
        outputs.contains("output \"dns_names\""),
        "no dns_names output"
    );

    let deployment = read("deploy/k8s/deployment.yaml");
    for (secret, mount) in [
        (
            "secretName: sigillr-tls\n",
            "mountPath: /run/secrets/sigillr-tls, readOnly: true",
        ),
        (
            "secretName: sigillr-login-tls\n",
            "mountPath: /run/secrets/sigillr-login-tls, readOnly: true",
        ),
    ] {
        assert!(
            deployment.contains(secret),
            "the Deployment lacks `{secret}`"
        );
        assert!(deployment.contains(mount), "the Deployment lacks `{mount}`");
    }
    let config = read("deploy/k8s/configmap.yaml");
    for key in [
        "SIGILLR_CERT_ORIGIN_TLS_CERT_FILE: \"/run/secrets/sigillr-login-tls/tls.crt\"",
        "SIGILLR_CERT_ORIGIN_TLS_KEY_FILE: \"/run/secrets/sigillr-login-tls/tls.key\"",
    ] {
        assert!(config.contains(key), "the ConfigMap lacks `{key}`");
    }

    let op = sigillr_archtest::public_instance().1;
    for file in [
        "deploy/tofu/envs/example/main.tf",
        "deploy/tofu/envs/example/variables.tf",
        "deploy/tofu/envs/example/terraform.tfvars.example",
    ] {
        let text = read(file);
        for (i, _) in text.match_indices("://") {
            let host: String = text[i + 3..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || ".-".contains(*c))
                .collect();
            // A sentence may end right after the URL: its full stop is not part of the host.
            let host = host.trim_end_matches('.');
            let allowed = host == "example.org"
                || host.ends_with(".example.org")
                || host == "github.com"
                    && text[i..].starts_with("://github.com/startr-trade/sigillr");
            assert!(allowed, "{file} names a host outside example.org: {host}");
        }
        assert!(!text.contains(&op), "{file} names an instance");
    }
    let example_vars = read("deploy/tofu/envs/example/variables.tf");
    for name in [
        "public_origin",
        "login_origin",
        "database_url_secret",
        "kubeconfig_path",
    ] {
        let body = tf_variable(&example_vars, name)
            .unwrap_or_else(|| panic!("envs/example lacks variable {name}"));
        assert!(
            !body.lines().any(|l| l.trim_start().starts_with("default")),
            "envs/example variable {name} must have no default"
        );
    }
}

/// The settings that are required only when another one is in force: (needed, when). The second
/// is in force when the deploy files give it a value or its default is a value (as
/// `SIGILLR_SEALER=local` is). Kept beside `Config::build`'s own checks
/// (`crates/sigillr/src/config/mod.rs`); a new conditional requirement adds its row here.
const REQUIRED_WHEN: &[(&str, &str)] = &[
    ("SIGILLR_SEAL_KEY", "SIGILLR_SEALER"),
    ("SIGILLR_CERT_ORIGIN_TLS_CERT_FILE", "SIGILLR_CERT_ORIGIN"),
    ("SIGILLR_CERT_ORIGIN_TLS_KEY_FILE", "SIGILLR_CERT_ORIGIN"),
    ("SIGILLR_TRANSIT_TOKEN_FILE", "SIGILLR_TRANSIT_ADDR"),
    ("SIGILLR_AUDIT_S3_BUCKET", "SIGILLR_AUDIT_S3_ENDPOINT"),
    (
        "SIGILLR_AUDIT_S3_ACCESS_KEY_ID",
        "SIGILLR_AUDIT_S3_ENDPOINT",
    ),
    (
        "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY",
        "SIGILLR_AUDIT_S3_ENDPOINT",
    ),
];

/// FEAT-023 T17. Every row of the settings table that the server requires (its default is
/// `Required`, or it is required under another row that is in force, [`REQUIRED_WHEN`]) has a
/// source in the deploy files: a ConfigMap entry (or one the module writes), or a Deployment env
/// entry, as the variable itself or its `_FILE` form. A `_FILE` path into Secret sigillr is an item
/// the Deployment mounts, a key of `secrets.example.yaml` and a key the kind environment generates.
#[test]
fn required_settings_have_a_deploy_source() {
    let root = sigillr_archtest::repo_root();
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_else(|_| panic!("{p}"));
    let table = read("crates/sigillr/src/config/settings.rs");
    let configmap = read("deploy/k8s/configmap.yaml");
    let deployment = read("deploy/k8s/deployment.yaml");
    let module = read("deploy/tofu/modules/sigillr/main.tf");
    let example = read("deploy/k8s/secrets.example.yaml");
    let kind = read("deploy/tofu/envs/kind/main.tf");

    // (env, name, default): "required", "value" or "unset".
    let rows: Vec<(&str, &str, &str)> = table
        .lines()
        .filter(|l| l.trim_start().starts_with("s(\""))
        .map(|l| {
            let parts: Vec<&str> = l.split('"').collect();
            let rest = parts.get(4).copied().unwrap_or("");
            let default = if rest.contains(" Required,") {
                "required"
            } else if rest.contains(" Value(") {
                "value"
            } else {
                "unset"
            };
            (parts[3], parts[1], default)
        })
        .collect();
    assert!(
        rows.len() > 50 && rows.iter().any(|r| r.0 == "SIGILLR_SEAL_KEY"),
        "the settings table was not read: {} rows",
        rows.len()
    );

    // What the server's container is given: the ConfigMap (with what the module writes into it)
    // and the Deployment's own env entries.
    let mut given: BTreeMap<String, String> = BTreeMap::new();
    for l in configmap.lines().filter(|l| l.starts_with("  SIGILLR_")) {
        if let Some((k, v)) = l.trim().split_once(':') {
            given.insert(k.to_owned(), v.trim().trim_matches('"').to_owned());
        }
    }
    for l in module
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("SIGILLR_"))
    {
        if let Some((k, _)) = l.split_once('=') {
            given.insert(k.trim().to_owned(), String::new());
        }
    }
    for l in deployment.lines().map(str::trim) {
        if let Some(k) = l.strip_prefix("- name: SIGILLR_") {
            given.insert(format!("SIGILLR_{}", k.trim()), String::new());
        }
    }
    let source = |env: &str| {
        given
            .get(env)
            .or_else(|| given.get(&format!("{env}_FILE")))
            .cloned()
    };
    let in_force =
        |env: &str| source(env).is_some() || rows.iter().any(|r| r.0 == env && r.2 == "value");

    let mut needed: Vec<(&str, &str)> = rows
        .iter()
        .filter(|r| r.2 == "required")
        .map(|r| (r.0, r.1))
        .collect();
    for (env, when) in REQUIRED_WHEN {
        let row = rows
            .iter()
            .find(|r| r.0 == *env)
            .unwrap_or_else(|| panic!("REQUIRED_WHEN names {env}, which is not a setting"));
        if in_force(when) {
            needed.push((row.0, row.1));
        }
    }

    let mut gaps = vec![];
    for (env, name) in needed {
        let Some(value) = source(env) else {
            gaps.push(format!("{env} ({name}) has no source in deploy/"));
            continue;
        };
        // A file in Secret sigillr: mounted, documented and generated for kind.
        if let Some(file) = value.strip_prefix("/run/secrets/sigillr/") {
            if !deployment.contains(&format!("path: {file} }}")) {
                gaps.push(format!(
                    "{env} ({name}): the Deployment does not mount key {file}"
                ));
            }
            if !example.contains(&format!("\n  {file}: \"\"")) {
                gaps.push(format!(
                    "{env} ({name}): secrets.example.yaml has no key {file}"
                ));
            }
            if !kind.contains(&format!(" {file} ")) && !kind.contains(&format!("\"{file}\"")) {
                gaps.push(format!(
                    "{env} ({name}): the kind environment does not set key {file}"
                ));
            }
        } else if let Some(dir) = value
            .strip_prefix("/run/secrets/")
            .and_then(|r| r.split('/').next())
            && !deployment.contains(&format!("mountPath: /run/secrets/{dir},"))
        {
            gaps.push(format!(
                "{env} ({name}): the Deployment mounts nothing at /run/secrets/{dir}"
            ));
        }
    }
    assert!(
        gaps.is_empty(),
        "required settings without a source:\n{}",
        gaps.join("\n")
    );
}

/// FTR-001 T6 (supporting R-1, MNT-006 T8): the audit sink's deployment is read from the
/// manifests, with no object store needed: the Deployment takes every `SIGILLR_AUDIT_S3_*` entry
/// from Secret `sigillr-audit` and mounts that Secret's secret key, the example Secret has each
/// key, and the spool directory of the ConfigMap is on the registry volume (the writer's volume).
#[test]
fn audit_sink_manifests_name_secret_settings_and_spool() {
    let deployment = read("deploy/k8s/deployment.yaml");
    let configmap = read("deploy/k8s/configmap.yaml");
    let secrets = read("deploy/k8s/secrets.example.yaml");
    let keys = [
        "SIGILLR_AUDIT_S3_ENDPOINT",
        "SIGILLR_AUDIT_S3_BUCKET",
        "SIGILLR_AUDIT_S3_REGION",
        "SIGILLR_AUDIT_S3_ACCESS_KEY_ID",
        "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY_FILE",
    ];
    for key in keys {
        assert!(
            deployment.contains(&format!("- name: {key}"))
                && deployment.contains(&format!("name: sigillr-audit, key: {key}")),
            "the Deployment takes {key} from Secret sigillr-audit"
        );
        assert!(
            secrets.contains(&format!("  {key}: ")),
            "secrets.example.yaml has {key}"
        );
    }
    assert!(
        !configmap.contains("SIGILLR_AUDIT_S3_"),
        "the audit store's settings are in the Secret, not the ConfigMap"
    );
    let audit_secret = secrets
        .split("\n---")
        .find(|d| d.contains("name: sigillr-audit"))
        .expect("Secret sigillr-audit in secrets.example.yaml");
    assert!(audit_secret.contains("kind: Secret"), "{audit_secret}");
    assert!(
        audit_secret.contains("secret-access-key: "),
        "the secret key is a key of its own, mounted as a file"
    );
    assert!(
        deployment.contains("mountPath: /run/secrets/sigillr-audit")
            && deployment.contains("secretName: sigillr-audit"),
        "the Deployment mounts Secret sigillr-audit"
    );

    let spool = configmap
        .lines()
        .find_map(|l| l.trim().strip_prefix("SIGILLR_AUDIT_SPOOL_DIR:"))
        .map(|v| v.trim().trim_matches('"').to_owned())
        .expect("SIGILLR_AUDIT_SPOOL_DIR in the ConfigMap");
    let registry_mount = deployment
        .lines()
        .find_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("- { name: registry, mountPath: ")?;
            Some(
                rest.trim_end_matches('}')
                    .trim()
                    .trim_end_matches(',')
                    .to_owned(),
            )
        })
        .expect("the registry volume's mount");
    assert!(
        spool.starts_with(&format!("{registry_mount}/")),
        "the spool {spool} is on the registry volume {registry_mount}"
    );
}

/// DEF-019 R-1. The release's `image-scan` job unpacks the OCI archive into a folder before the
/// first Trivy step, and every Trivy step reads that folder: Trivy takes a `.tar` as a
/// `docker save` archive and cannot open an OCI archive. FTR-023: the folder is made by
/// `skopeo copy … oci:sigillr-image-oci`, which takes the leg's platform out of the index.
#[test]
fn release_image_scan_reads_unpacked_oci_archive() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let scan = job(&jobs, "image-scan");
    let unpack = scan
        .body
        .lines()
        .position(|l| {
            let t = l.trim();
            t.starts_with("run: skopeo copy ")
                && t.contains(" oci-archive:sigillr-image.tar ")
                && t.ends_with(" oci:sigillr-image-oci")
        })
        .map(|i| {
            scan.body
                .lines()
                .take(i)
                .map(|l| l.len() + 1)
                .sum::<usize>()
        })
        .expect("image-scan makes sigillr-image-oci out of sigillr-image.tar");
    let first_trivy = scan
        .body
        .find("aquasecurity/trivy-action@")
        .expect("image-scan runs Trivy");
    assert!(
        unpack < first_trivy,
        "the archive is unpacked before Trivy runs"
    );
    let inputs: Vec<&str> = scan
        .body
        .lines()
        .map(str::trim)
        .filter_map(|l| l.strip_prefix("input:"))
        .map(str::trim)
        .collect();
    assert_eq!(
        inputs.len(),
        scan.body.matches("aquasecurity/trivy-action@").count(),
        "every Trivy step names its input"
    );
    for input in inputs {
        assert_eq!(
            input, "sigillr-image-oci",
            "a Trivy step reads `{input}`, not the unpacked folder"
        );
    }
    let image = job(&jobs, "image");
    assert!(
        image
            .body
            .contains("outputs: type=oci,dest=sigillr-image.tar"),
        "the image job writes the OCI archive the scan unpacks"
    );
}

/// DEF-019 R-2. The runtime stage is built on the distroless base without OpenSSL; the one library
/// the binary loads beyond the C library, `libgcc_s.so.1`, is copied from the builder with its
/// Debian package record, so the scan checks it. FTR-023: the library lands at the built platform's
/// own library path (`COPY --from=bin /out/lib/ /lib/`), so no platform is assumed.
#[test]
fn runtime_image_has_no_openssl_and_records_libgcc() {
    let ins = instructions(&read("Dockerfile"));
    let last_from = ins
        .iter()
        .rposition(|l| l.starts_with("FROM "))
        .expect("a FROM");
    let runtime = &ins[last_from..];
    assert!(
        runtime[0].starts_with("FROM gcr.io/distroless/base-nossl-debian12:nonroot@sha256:"),
        "the runtime base is `{}`, not distroless base-nossl",
        runtime[0]
    );
    for copy in [
        "COPY --from=bin /out/lib/ /lib/",
        "COPY --from=bin /out/libgcc-s1.status /var/lib/dpkg/status.d/libgcc-s1",
    ] {
        assert!(
            runtime.iter().any(|l| l == copy),
            "the runtime stage lacks `{copy}`"
        );
    }
    // MNT-007: the runtime stage's source is `${BIN}`, which defaults to the stage that builds.
    let builder = ins[..last_from].join("\n");
    assert!(
        builder.contains(r#"cp "/lib/$triple/libgcc_s.so.1" "/out/lib/$triple/""#)
            && builder.contains("dpkg-query -s libgcc-s1 > /out/libgcc-s1.status"),
        "the builder stage writes the library and its package record to /out"
    );
}

/// The instructions of the Dockerfile stage named `name` (its `FROM` line first), up to the next
/// `FROM`.
fn stage<'a>(ins: &'a [String], name: &str) -> &'a [String] {
    let start = ins
        .iter()
        .position(|l| l.starts_with("FROM ") && l.ends_with(&format!(" AS {name}")))
        .unwrap_or_else(|| panic!("the Dockerfile has no `{name}` stage"));
    let end = ins[start + 1..]
        .iter()
        .position(|l| l.starts_with("FROM "))
        .map_or(ins.len(), |e| start + 1 + e);
    &ins[start..end]
}

/// FTR-023 R-4. Each platform's image takes `libgcc_s.so.1` and its package record from that
/// platform's own builder, at that platform's library path: the builder and the release's Debian
/// build ask `gcc -print-multiarch` for the folder, the runtime stage copies the whole `lib/` tree,
/// and the Dockerfile names no processor anywhere.
#[test]
fn runtime_image_takes_libgcc_from_the_built_platform() {
    let text = read("Dockerfile");
    let ins = instructions(&text);
    let builder = stage(&ins, "builder").join("\n");
    assert!(
        builder.contains(r#"triple="$(gcc -print-multiarch)""#)
            && builder.contains(r#"mkdir -p "/out/lib/$triple""#)
            && builder.contains(r#"cp "/lib/$triple/libgcc_s.so.1" "/out/lib/$triple/""#),
        "the builder copies libgcc_s.so.1 from its own multiarch folder"
    );
    assert!(
        stage(&ins, "runtime")
            .iter()
            .any(|l| l == "COPY --from=bin /out/lib/ /lib/"),
        "the runtime stage copies /out/lib/ into /lib/"
    );
    for (i, line) in text.lines().enumerate() {
        for word in ["x86_64-linux-gnu", "aarch64-linux-gnu", "amd64", "arm64"] {
            assert!(
                !line.contains(word),
                "Dockerfile line {} names `{word}`: {line}",
                i + 1
            );
        }
    }
    let release = read(".github/workflows/release.yml");
    let jobs = jobs(&release);
    let build = &job(&jobs, "build").body;
    let step = build
        .find("name: build (Debian builder)")
        .expect("the build job has the `build (Debian builder)` step");
    let rest = &build[step..];
    let end = rest[1..].find("- name:").map_or(rest.len(), |e| e + 1);
    assert!(
        rest[..end].contains(r#"triple="$(gcc -print-multiarch)""#)
            && rest[..end].contains(r#"cp "/lib/$triple/libgcc_s.so.1""#)
            && rest[..end].contains("dpkg-query -s libgcc-s1 > target/image-bin/libgcc-s1.status"),
        "the release's Debian build takes the library from its own multiarch folder"
    );
}

/// FTR-023 R-1. Assembling the image runs no instruction of any platform: the stages
/// `bin-prebuilt`, `bin` and `runtime` hold no `RUN`, and `bin-prebuilt` takes the platform's
/// folder by `TARGETARCH`, so a multi-platform build on one processor needs no emulator.
#[test]
fn image_assembly_runs_no_instruction() {
    let ins = instructions(&read("Dockerfile"));
    for name in ["bin-prebuilt", "bin", "runtime"] {
        let runs: Vec<&String> = stage(&ins, name)
            .iter()
            .filter(|l| l.starts_with("RUN "))
            .collect();
        assert!(runs.is_empty(), "stage `{name}` runs {runs:?}");
    }
    assert_eq!(
        &stage(&ins, "bin-prebuilt")[1..],
        ["ARG TARGETARCH", "COPY prebuilt/${TARGETARCH}/ /out/"],
        "bin-prebuilt takes prebuilt/<TARGETARCH>/"
    );
}

/// MNT-007 R-3 (image half). The runtime stage copies the binary, the library and its package
/// record from `${BIN}`; `BIN` defaults to `bin-source` (the builder, so `docker build .` compiles as
/// before); `bin-prebuilt` takes them from `prebuilt/`; and the release's `image` job passes
/// `BIN=bin-prebuilt` and compiles nothing.
#[test]
fn image_copies_the_prebuilt_binary() {
    let ins = instructions(&read("Dockerfile"));
    let first_from = ins
        .iter()
        .position(|l| l.starts_with("FROM "))
        .expect("a FROM");
    assert!(
        ins[..first_from].iter().any(|l| l == "ARG BIN=bin-source"),
        "a global `ARG BIN=bin-source` precedes the first FROM"
    );
    assert!(
        ins.iter().any(|l| l == "FROM builder AS bin-source"),
        "`bin-source` names the existing builder"
    );
    let prebuilt = ins
        .iter()
        .position(|l| l == "FROM scratch AS bin-prebuilt")
        .expect("a `bin-prebuilt` stage");
    // FTR-023: one folder per platform, chosen by TARGETARCH.
    assert_eq!(ins[prebuilt + 1], "ARG TARGETARCH");
    assert_eq!(ins[prebuilt + 2], "COPY prebuilt/${TARGETARCH}/ /out/");
    let last_from = ins.iter().rposition(|l| l.starts_with("FROM ")).unwrap();
    assert!(
        prebuilt < last_from,
        "bin-prebuilt comes before the runtime stage"
    );
    let runtime = &ins[last_from..];
    assert!(
        ins.iter().any(|l| l == "FROM ${BIN} AS bin"),
        "a `bin` stage names the chosen source, as `COPY --from` takes no variable"
    );
    // DEF-033: flags may come in any order (`COPY --chmod=0755 --from=bin …`).
    let from_bin: Vec<&String> = runtime
        .iter()
        .filter(|l| copy_from(l) == Some("bin"))
        .filter(|l| l.split_whitespace().any(|w| w.starts_with("/out/")))
        .collect();
    assert_eq!(
        from_bin.len(),
        3,
        "three runtime COPYs take from the bin stage: {from_bin:?}"
    );
    assert!(
        !runtime.iter().any(|l| copy_from(l) == Some("builder")),
        "no runtime COPY names the builder directly"
    );
    let release = read(".github/workflows/release.yml");
    let jobs = jobs(&release);
    let image = job(&jobs, "image");
    assert!(
        image.body.contains("BIN=bin-prebuilt"),
        "the image job passes BIN=bin-prebuilt"
    );
    // FTR-023: one download per platform, into that platform's folder.
    for arch in ["amd64", "arm64"] {
        assert!(
            image.body.contains(&format!(
                "          name: image-binary-{arch}\n          path: prebuilt/{arch}\n"
            )),
            "the image job downloads image-binary-{arch} into prebuilt/{arch}"
        );
    }
    assert!(
        !image.body.contains("cargo build") && !image.body.contains("rustup"),
        "the image job compiles nothing"
    );
    assert!(
        image.needs.iter().any(|n| n == "build"),
        "the image job needs the build job"
    );
}

/// DEF-020 R-1. Every artifact download in the release workflow names what it takes; the
/// `artifact-scan` and `publish` jobs take `sigillr-*`, and only the `build`, `sbom` and (FTR-017)
/// `clients` jobs upload under that prefix, so the image's artifacts cannot reach the archive scan or the release's assets.
#[test]
fn release_downloads_name_what_they_take() {
    let text = read(".github/workflows/release.yml");
    let jobs = jobs(&text);
    let lines: Vec<&str> = text.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        if !l.contains("uses: actions/download-artifact@") {
            continue;
        }
        let indent = l.len() - l.trim_start().len();
        let scoped = lines[i + 1..]
            .iter()
            .take_while(|n| n.trim().is_empty() || n.len() - n.trim_start().len() > indent)
            .any(|n| {
                let t = n.trim();
                t.starts_with("name:") || t.starts_with("pattern:")
            });
        assert!(
            scoped,
            "release.yml line {}: a download with no name or pattern takes every artifact of the run",
            i + 1
        );
    }
    for name in ["artifact-scan", "publish"] {
        assert!(
            job(&jobs, name).body.contains("pattern: sigillr-*"),
            "the {name} job must download by `pattern: sigillr-*`"
        );
    }
    for (job_name, j) in &jobs {
        let body_lines: Vec<&str> = j.body.lines().collect();
        for (i, l) in body_lines.iter().enumerate() {
            if !l.contains("uses: actions/upload-artifact@") {
                continue;
            }
            let uploaded = body_lines[i + 1..]
                .iter()
                .map(|n| n.trim())
                .take_while(|n| !n.starts_with("- "))
                .find_map(|n| n.strip_prefix("name:"))
                .map(str::trim)
                .expect("an upload names its artifact");
            if uploaded.starts_with("sigillr-") {
                assert!(
                    // FTR-017: `clients` uploads the transport clients and the vectors.
                    job_name == "build" || job_name == "sbom" || job_name == "clients",
                    "the {job_name} job uploads `{uploaded}`, which `pattern: sigillr-*` would take"
                );
            }
        }
    }
}

/// The body of `resource "<kind>" "<name>" { … }` in a `.tf` file (up to the closing `}` at column 0).
fn tf_resource<'a>(text: &'a str, kind: &str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("resource \"{kind}\" \"{name}\" {{"))?;
    let body = &text[start..];
    let end = body.find("\n}").map_or(body.len(), |e| e + 2);
    Some(&body[..end])
}

/// FTR-016 R-1. The form-token key is made by the module only when `generate_secrets` is on (off
/// by default), and the example Secret still lists the key for an operator who brings it.
#[test]
fn module_generates_form_token_key_only_when_asked() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let body = tf_variable(&vars, "generate_secrets").expect("variable generate_secrets");
    assert!(
        body.contains("default     = false"),
        "generate_secrets must default to false"
    );
    let secrets = read("deploy/tofu/modules/sigillr/secrets.tf");
    let res = tf_resource(&secrets, "random_bytes", "csrf_key").expect("random_bytes csrf_key");
    assert!(
        res.contains("count  = var.generate_secrets ? 1 : 0"),
        "random_bytes.csrf_key is not counted on generate_secrets"
    );
    assert!(res.contains("length = 32"));
    let example = read("deploy/k8s/secrets.example.yaml");
    assert!(
        example.contains("\n  SIGILLR_CSRF_KEY: \"\""),
        "secrets.example.yaml no longer lists SIGILLR_CSRF_KEY"
    );
}

/// FTR-016 R-2 (supporting). The two high-value keys and the encryption assertion default to
/// false, and each key's resource refuses to plan without the assertion.
#[test]
fn high_value_keys_have_preconditions_and_default_off() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    for name in [
        "generate_seal_key",
        "generate_registry_signing_key",
        "state_encryption_configured",
    ] {
        let body = tf_variable(&vars, name).unwrap_or_else(|| panic!("variable {name}"));
        assert!(body.contains("type        = bool"), "{name} is not a bool");
        assert!(
            body.contains("default     = false"),
            "{name} must default to false"
        );
    }
    let secrets = read("deploy/tofu/modules/sigillr/secrets.tf");
    for (kind, name, switch) in [
        ("random_bytes", "seal_key", "generate_seal_key"),
        (
            "tls_private_key",
            "registry_signing",
            "generate_registry_signing_key",
        ),
    ] {
        let res = tf_resource(&secrets, kind, name).unwrap_or_else(|| panic!("{kind}.{name}"));
        assert!(
            res.contains(&format!("count     = var.{switch} ? 1 : 0"))
                || res.contains(&format!("count  = var.{switch} ? 1 : 0"))
        );
        assert!(
            res.contains("precondition {"),
            "{kind}.{name} has no precondition"
        );
        assert!(
            res.contains("condition     = var.state_encryption_configured"),
            "{kind}.{name}: the precondition does not test var.state_encryption_configured"
        );
        assert!(
            res.contains("state encryption"),
            "{kind}.{name}: the message must name state encryption"
        );
    }
    let seal = tf_resource(&secrets, "random_bytes", "seal_key").expect("seal_key");
    assert!(
        seal.contains("prevent_destroy = true"),
        "the sealing key must not be replaceable by a plan (no re-seal command)"
    );
    let refuse = tf_resource(&secrets, "terraform_data", "refuse_unusable_combinations")
        .expect("refuse_unusable_combinations");
    assert!(
        refuse.contains("local.signers != \"\"") && refuse.contains("registry_allowed_signers")
    );
}

/// FTR-016 R-3. The module makes no certificate, no audit credential and no database address; its
/// only `tls_private_key` is the registry signing key.
#[test]
fn module_generates_no_certificates_or_audit_credentials() {
    for file in ["secrets.tf", "main.tf"] {
        let text = read(&format!("deploy/tofu/modules/sigillr/{file}"));
        for bad in [
            "tls_self_signed_cert",
            "tls_locally_signed_cert",
            "tls_cert_request",
            "SIGILLR_AUDIT_S3",
            "_DATABASE_URL",
        ] {
            assert!(!text.contains(bad), "{file} contains {bad}");
        }
    }
    let mut keys = vec![];
    for file in ["secrets.tf", "main.tf", "outputs.tf"] {
        let text = read(&format!("deploy/tofu/modules/sigillr/{file}"));
        keys.extend(
            text.lines()
                .filter(|l| l.starts_with("resource \"tls_private_key\""))
                .map(str::to_owned),
        );
    }
    assert_eq!(
        keys,
        ["resource \"tls_private_key\" \"registry_signing\" {"],
        "the module's only tls_private_key is registry_signing"
    );
}

/// FTR-016 R-4 (supporting). Every text anchor the module replaces is present exactly once in the
/// manifest it edits, and the module names the same anchor.
#[test]
fn generated_secret_wiring_anchors_exist() {
    let deployment = read("deploy/k8s/deployment.yaml");
    let init = read("deploy/k8s/dev/registry-init.yaml");
    let main = read("deploy/tofu/modules/sigillr/main.tf");
    // (manifest text, the anchor in it, the anchor as the module writes it).
    let mut anchors: Vec<(&str, String, String)> = vec![];
    for k in [
        "SIGILLR_CSRF_KEY",
        "SIGILLR_SEAL_KEY",
        "registry-signing-key",
    ] {
        let a = format!("              - {{ key: {k}, path: {k} }}\n");
        anchors.push((&deployment, a.clone(), a));
    }
    for a in [
        "        - name: audit\n          secret:\n",
        "            - { name: audit, mountPath: /run/secrets/sigillr-audit, readOnly: true }\n",
    ] {
        anchors.push((&deployment, a.to_owned(), a.to_owned()));
    }
    anchors.push((
        &init,
        "        - name: signing-key\n          secret:\n            secretName: sigillr\n".to_owned(),
        "        - name: signing-key\n          secret:\n            secretName: ${var.secret_name}\n".to_owned(),
    ));
    let mount =
        "            - { name: signing-key, mountPath: /run/secrets/sigillr, readOnly: true }\n";
    anchors.push((&init, mount.to_owned(), mount.to_owned()));
    for (text, in_yaml, in_module) in anchors {
        assert_eq!(
            text.matches(&in_yaml).count(),
            1,
            "manifest anchor is not present exactly once: {in_yaml:?}"
        );
        let escaped = in_module.replace('\n', "\\n");
        assert!(
            main.contains(&escaped),
            "main.tf does not name the anchor {escaped:?}"
        );
    }
    // The three keys the module can generate are keys of the example Secret.
    let example = read("deploy/k8s/secrets.example.yaml");
    for k in [
        "SIGILLR_CSRF_KEY",
        "SIGILLR_SEAL_KEY",
        "registry-signing-key",
    ] {
        assert!(
            example.contains(&format!("\n  {k}: \"\"")),
            "secrets.example.yaml lacks {k}"
        );
    }
}

/// FTR-016 R-5 (supporting). The example environment ties the module's encryption assertion to a
/// real block: the `encryption` block (commented, ready to uncomment) enforces encryption of state
/// and plan with a passphrase of at least 16 characters; the assertion is passed through from a
/// variable that defaults to false and is never a literal `true` in `main.tf`; every generation
/// switch defaults to false and is shown false in the tfvars example.
#[test]
fn example_env_ties_state_encryption_to_the_module_assertion() {
    let main = read("deploy/tofu/envs/example/main.tf");
    let vars = read("deploy/tofu/envs/example/variables.tf");
    let tfvars = read("deploy/tofu/envs/example/terraform.tfvars.example");
    // The block with its leading comment marks removed, as an operator would uncomment it.
    let uncommented: String = main
        .lines()
        .map(|l| l.trim_start().strip_prefix("# ").unwrap_or(l.trim_start()))
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "encryption {",
        "key_provider \"pbkdf2\" \"state\" {",
        "passphrase = var.state_passphrase",
        "method \"aes_gcm\" \"state\" {",
        "variable \"state_passphrase\" {",
        "sensitive   = true",
        "length(var.state_passphrase) >= 16",
    ] {
        assert!(
            uncommented.contains(needle),
            "envs/example/main.tf lacks `{needle}`"
        );
    }
    for block in ["state {", "plan {"] {
        let at = uncommented
            .find(&format!("\n  {block}"))
            .unwrap_or_else(|| panic!("the encryption block has no `{block}`"));
        let body = &uncommented[at..];
        let body = &body[..body.find('}').unwrap_or(body.len())];
        assert!(
            body.contains("enforced = true"),
            "`{block}` of the encryption block is not enforced"
        );
    }
    assert!(
        main.contains("KMS") || main.contains("kms"),
        "the block's comment names no KMS provider"
    );
    assert!(
        main.contains("state_encryption_configured   = var.state_encryption_configured"),
        "the assertion must be passed through from a variable"
    );
    for l in main.lines().filter(|l| !l.trim_start().starts_with('#')) {
        assert!(
            !(l.contains("state_encryption_configured") && l.contains("= true")),
            "envs/example/main.tf sets the encryption assertion to a literal true: {l}"
        );
    }
    for name in [
        "generate_secrets",
        "generate_seal_key",
        "generate_registry_signing_key",
        "state_encryption_configured",
    ] {
        let body = tf_variable(&vars, name).unwrap_or_else(|| panic!("envs/example lacks {name}"));
        assert!(
            body.contains("default     = false"),
            "envs/example: {name} must default to false"
        );
        assert!(
            tfvars.contains(name)
                && tfvars
                    .lines()
                    .any(|l| l.starts_with(name) && l.trim_end().ends_with("= false")),
            "terraform.tfvars.example does not show {name} = false"
        );
    }
}

/// FTR-016 R-2. With `tofu` on PATH (skipped otherwise, like `tofu_module_validates`): in a copy of
/// `deploy/`, a targeted plan of each high-value key with `state_encryption_configured` false
/// exits non-zero and names state encryption; with it true the plan gets past the precondition. A
/// targeted plan of the module's `refuse_unusable_combinations` fails when no signer is pinned and
/// passes with the signing key generated. Targeted plans need no cluster.
#[test]
fn module_refuses_high_value_keys_without_state_encryption() {
    let tofu = std::env::var("TOFU").unwrap_or_else(|_| "tofu".to_string());
    if sigillr_testkit::tool::run_tool(
        std::process::Command::new(&tofu).arg("version"),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .is_err()
    {
        println!(
            "module_refuses_high_value_keys_without_state_encryption: skipped, `{tofu}` is not on PATH"
        );
        return;
    }
    let work = std::env::temp_dir().join(format!("sigillr-tofu-refuse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    copy_dir(&sigillr_archtest::repo_root().join("deploy"), &work);
    let cache = tofu_cache::plugin_cache();
    let lock = tofu_cache::lock_cache(&cache);
    let dir = work.join("tofu/envs/example");
    let run = |args: &[&str]| tofu_cache::run_tofu(&tofu, &cache, &dir, args, &lock);
    let init = run(&["init", "-backend=false", "-input=false", "-no-color"]);
    assert!(init.status.success(), "tofu init failed");
    let plan = |target: &str, vars: &[&str]| {
        let mut args = vec![
            "plan",
            "-no-color",
            "-input=false",
            "-var=image_tag=0.2.0",
            "-var=public_origin=https://sigillr.example.org",
            "-var=login_origin=https://login.sigillr.example.org",
            "-var=database_url_secret=sigillr",
            "-var=tls_secret_name=sigillr-tls",
            "-var=login_tls_secret_name=sigillr-login-tls",
            "-var=kubeconfig_path=/nonexistent/kubeconfig",
        ];
        args.extend(vars.iter().copied());
        let target = format!("-target=module.sigillr.{target}");
        args.push(&target);
        let out = run(&args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    };
    for (switch, target) in [
        ("generate_seal_key", "random_bytes.seal_key"),
        (
            "generate_registry_signing_key",
            "tls_private_key.registry_signing",
        ),
    ] {
        let on = format!("-var={switch}=true");
        let (ok, text) = plan(target, &[&on, "-var=state_encryption_configured=false"]);
        assert!(!ok, "{switch} without state encryption planned:\n{text}");
        assert!(
            text.replace('\n', " ").contains("state encryption")
                || text
                    .replace('\n', " ")
                    .contains("OpenTofu state encryption"),
            "{switch}: the refusal does not name state encryption:\n{text}"
        );
        let (ok, text) = plan(target, &[&on, "-var=state_encryption_configured=true"]);
        assert!(ok, "{switch} with state encryption did not plan:\n{text}");
    }
    let (ok, text) = plan("terraform_data.refuse_unusable_combinations", &[]);
    assert!(!ok, "no signer and no generated key planned:\n{text}");
    assert!(text.contains("registry_allowed_signers") || text.contains("signer"));
    let (ok, text) = plan(
        "terraform_data.refuse_unusable_combinations",
        &[
            "-var=generate_registry_signing_key=true",
            "-var=state_encryption_configured=true",
        ],
    );
    assert!(
        ok,
        "a generated signing key did not satisfy the signer rule:\n{text}"
    );
    let _ = std::fs::remove_dir_all(&work);
}

/// The `metadata.name` of a manifest document (its first `  name: ` line).
fn doc_name(doc: &str) -> &str {
    doc.lines()
        .find_map(|l| l.strip_prefix("  name: "))
        .unwrap_or("?")
        .trim()
}

/// DEF-027 R-1. Every workload document under `deploy/k8s` switches service links off once, so a
/// Service named `sigillr` injects no `SIGILLR_*` variables into its pods.
#[test]
fn k8s_pods_disable_service_links() {
    let mut workloads = 0;
    for (path, doc) in k8s_docs() {
        let Some(kind) = kind_of(&doc) else { continue };
        if !matches!(
            kind,
            "Deployment" | "Job" | "StatefulSet" | "DaemonSet" | "Pod"
        ) {
            continue;
        }
        workloads += 1;
        let n = doc
            .lines()
            .filter(|l| *l == "      enableServiceLinks: false")
            .count();
        assert_eq!(
            n,
            1,
            "{path}: {kind} {} must set `enableServiceLinks: false` once in its pod spec",
            doc_name(&doc)
        );
    }
    assert!(
        workloads >= 4,
        "found only {workloads} workloads under deploy/k8s"
    );
}

/// The `(name, key, optional)` of every flow-style `configMapKeyRef: { … }` in a document.
fn configmap_key_refs(doc: &str) -> Vec<(String, String, bool)> {
    let mut out = vec![];
    for line in doc.lines() {
        let Some(rest) = line.split("configMapKeyRef:").nth(1) else {
            continue;
        };
        let body = rest
            .trim()
            .trim_start_matches('{')
            .split('}')
            .next()
            .unwrap_or("");
        let mut name = String::new();
        let mut key = String::new();
        let mut optional = false;
        for field in body.split(',') {
            let Some((k, v)) = field.split_once(':') else {
                continue;
            };
            let v = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "name" => name = v,
                "key" => key = v,
                "optional" => optional = v == "true",
                _ => {}
            }
        }
        assert!(
            !name.is_empty() && !key.is_empty(),
            "a configMapKeyRef is not in the one-line form this test reads: `{}`",
            line.trim()
        );
        out.push((name, key, optional));
    }
    out
}

/// DEF-027 R-4. Every reference to a key of ConfigMap `sigillr` names a key that the shipped
/// `configmap.yaml` holds, or is optional: a missing required key stops the kubelet before the
/// container starts, with nothing in its log.
#[test]
fn configmap_key_refs_resolve_or_are_optional() {
    let cm = read("deploy/k8s/configmap.yaml");
    let data = cm
        .split("\ndata:\n")
        .nth(1)
        .expect("configmap.yaml has data");
    let keys: Vec<&str> = data
        .lines()
        .filter(|l| l.starts_with("  ") && !l.trim_start().starts_with('#'))
        .filter_map(|l| l.trim().split_once(':').map(|(k, _)| k.trim()))
        .collect();
    assert!(
        keys.contains(&"SIGILLR_LISTEN"),
        "read no keys from configmap.yaml"
    );
    let mut refs = 0;
    for (path, doc) in k8s_docs() {
        for (name, key, optional) in configmap_key_refs(&doc) {
            if name != "sigillr" {
                continue;
            }
            refs += 1;
            assert!(
                optional || keys.contains(&key.as_str()),
                "{path}: {} reads key {key} of ConfigMap sigillr, which configmap.yaml does not hold; \
                 add the row or mark the reference `optional: true`",
                doc_name(&doc)
            );
        }
    }
    assert!(refs > 0, "found no configMapKeyRef to ConfigMap sigillr");
}

/// DEF-027 R-2. The module takes a Transit engine: `transit_addr` (default empty, https only),
/// `transit_secret_name` and `transit_ca_configmap`; it writes the Transit rows only from the
/// engine's address, warns at plan time without one (a `check`), and outputs
/// `two_factor_available`; the Deployment mounts the optional token Secret where the token row
/// points; the Secrets example shows Secret `sigillr-transit` with an empty `token`.
#[test]
fn tofu_module_wires_transit() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let addr = tf_variable(&vars, "transit_addr").expect("variable transit_addr");
    assert!(
        addr.contains("default     = \"\""),
        "transit_addr must default to empty"
    );
    assert!(
        addr.contains("startswith(var.transit_addr, \"https://\")")
            && addr.contains("transit_addr must be an https address"),
        "transit_addr must be validated as https"
    );
    for name in ["transit_secret_name", "transit_ca_configmap"] {
        assert!(
            tf_variable(&vars, name).is_some(),
            "the module lacks {name}"
        );
    }

    let main = read("deploy/tofu/modules/sigillr/main.tf");
    let rows_at = main.find("transit_rows = ").expect("local transit_rows");
    let rows = &main[rows_at
        ..main[rows_at..]
            .find("\n\n")
            .map_or(main.len(), |e| rows_at + e)];
    assert!(
        rows.contains("local.transit_addr == \"\" ? {} :"),
        "transit_rows must be empty without an engine: {rows}"
    );
    for row in [
        "SIGILLR_TRANSIT_ADDR       = local.transit_addr",
        "SIGILLR_TRANSIT_TOKEN_FILE = \"/run/secrets/sigillr-transit/token\"",
        "SIGILLR_TRANSIT_CA_FILE = \"/run/sigillr-transit-ca/ca.crt\"",
    ] {
        assert!(rows.contains(row), "transit_rows lacks `{row}`");
    }
    assert!(
        main.contains("local.database_tls_rows), local.transit_rows)"),
        "the ConfigMap does not take transit_rows"
    );
    let check = main
        .split("check \"two_factor\" {")
        .nth(1)
        .expect("a check block for two-factor");
    assert!(
        check.contains("transit_addr"),
        "the check must name transit_addr"
    );

    let outputs = read("deploy/tofu/modules/sigillr/outputs.tf");
    assert!(
        outputs.contains("output \"two_factor_available\""),
        "outputs.tf lacks two_factor_available"
    );

    let deployment = read("deploy/k8s/deployment.yaml");
    assert!(
        deployment.contains(
            "            - { name: transit, mountPath: /run/secrets/sigillr-transit, readOnly: true }"
        ),
        "the Deployment does not mount the token where SIGILLR_TRANSIT_TOKEN_FILE points"
    );
    let volume = deployment
        .split("        - name: transit\n")
        .nth(1)
        .expect("volume transit");
    let volume: String = volume.lines().take(4).collect::<Vec<_>>().join("\n");
    assert!(
        volume.contains("secretName: sigillr-transit") && volume.contains("optional: true"),
        "volume transit must be the optional Secret sigillr-transit: {volume}"
    );

    let example = read("deploy/k8s/secrets.example.yaml");
    let secret = example
        .split("\n---\n")
        .find(|d| d.contains("  name: sigillr-transit\n"))
        .expect("secrets.example.yaml shows Secret sigillr-transit");
    assert!(
        secret.contains("kind: Secret"),
        "sigillr-transit must be a Secret"
    );
    assert!(
        secret.contains("  token: \"\""),
        "Secret sigillr-transit must show key token with no value"
    );
}

/// DEF-033 R-1. The artifact download that brings the release binary to the image build does not
/// keep its execute bit, so the runtime stage sets the mode itself on the line that copies
/// `/sigillr`; the library copies do not count.
#[test]
fn runtime_copies_the_binary_executable() {
    let ins = instructions(&read("Dockerfile"));
    let last_from = ins
        .iter()
        .rposition(|l| l.starts_with("FROM "))
        .expect("a FROM");
    let binary: Vec<&String> = ins[last_from..]
        .iter()
        .filter(|l| l.starts_with("COPY ") && l.split_whitespace().last() == Some("/sigillr"))
        .collect();
    assert_eq!(
        binary.len(),
        1,
        "one runtime COPY puts the binary at /sigillr: {binary:?}"
    );
    assert!(
        binary[0].split_whitespace().any(|w| w == "--chmod=0755"),
        "the runtime COPY of /sigillr does not set --chmod=0755: `{}`",
        binary[0]
    );
}

/// DEF-062. Runs `tofu test -filter=tests/<file>` in a copy of `deploy/tofu/modules/sigillr`
/// (after `init -backend=false`), under the cache lock; false when `tofu` is not on PATH.
fn module_tofu_test(file: &str) -> bool {
    let tofu = std::env::var("TOFU").unwrap_or_else(|_| "tofu".to_string());
    if sigillr_testkit::tool::run_tool(
        std::process::Command::new(&tofu).arg("version"),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .is_err()
    {
        println!("{file}: skipped, `{tofu}` is not on PATH");
        return false;
    }
    let stem = file.trim_end_matches(".tftest.hcl");
    let work =
        std::env::temp_dir().join(format!("sigillr-tofu-test-{stem}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    copy_dir(&sigillr_archtest::repo_root().join("deploy"), &work);
    let cache = tofu_cache::plugin_cache();
    let lock = tofu_cache::lock_cache(&cache);
    let dir = work.join("tofu/modules/sigillr");
    let filter = format!("-filter=tests/{file}");
    for args in [
        &["init", "-backend=false", "-input=false", "-no-color"][..],
        &["test", "-no-color", filter.as_str()][..],
    ] {
        let out = tofu_cache::run_tofu(&tofu, &cache, &dir, args, &lock);
        assert!(
            out.status.success(),
            "tofu {} failed for {file}:\n{}{}",
            args[0],
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&work);
    true
}

/// DEF-062 R-1. The module takes `operator_name` (empty by default, validated), renders it as
/// `SIGILLR_OPERATOR_NAME`, and the example environment passes and shows it; the module's
/// OpenTofu test passes.
#[test]
fn module_sets_the_operator_name() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let body =
        tf_variable(&vars, "operator_name").expect("the module lacks variable operator_name");
    assert!(
        body.contains("default     = \"\""),
        "operator_name defaults to empty"
    );
    assert!(body.contains("validation {"), "operator_name is validated");
    let main = read("deploy/tofu/modules/sigillr/main.tf");
    assert!(
        main.contains("operator_rows = var.operator_name == \"\" ? {} :"),
        "main.tf lacks the operator_rows local"
    );
    let configmap = &main[main
        .find("  configmap = merge(")
        .expect("the configmap local")..];
    let configmap = &configmap[..configmap
        .find("\n  })\n")
        .expect("end of the configmap local")];
    assert!(
        configmap.contains("local.operator_rows"),
        "the configmap local does not use operator_rows"
    );
    assert!(
        read("deploy/tofu/envs/example/main.tf").contains("= var.operator_name"),
        "the example environment does not pass operator_name"
    );
    assert!(
        read("deploy/tofu/envs/example/terraform.tfvars.example").contains("# operator_name"),
        "terraform.tfvars.example does not show operator_name"
    );
    module_tofu_test("operator_name.tftest.hcl");
}

/// DEF-062 R-2. The module's list of refused secret names is the server's secret settings; every
/// name the module writes is in `module_rows_any_switch`; the precondition and the example are
/// in place; the module's OpenTofu test passes.
#[test]
fn module_extra_settings_are_rendered_and_checked() {
    use std::collections::BTreeSet;
    let quoted = |line: &str| -> Vec<String> {
        line.split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    };
    let settings = read("crates/sigillr/src/config/settings.rs");
    let secrets: BTreeSet<String> = settings
        .lines()
        .filter(|l| l.trim_start().starts_with("s(\"") && l.contains(", true, \""))
        .map(|l| quoted(l).swap_remove(1))
        .collect();
    assert!(
        !secrets.is_empty(),
        "no secret setting found in settings.rs"
    );
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let body = tf_variable(&vars, "extra_settings").expect("the module lacks extra_settings");
    let listed: BTreeSet<String> = body
        .lines()
        .find(|l| l.contains("setintersection("))
        .map(|l| {
            let list = &l[l.find('[').expect("the list")..];
            quoted(list).into_iter().collect()
        })
        .expect("the secret-name validation");
    assert_eq!(
        listed, secrets,
        "extra_settings' secret list differs from settings.rs"
    );

    let main = read("deploy/tofu/modules/sigillr/main.tf");
    let any_switch = &main[main.find("module_rows_any_switch = [").expect("the list")..];
    let any_switch = &any_switch[..any_switch.find(']').expect("end of the list")];
    for file in ["main.tf", "secrets.tf", "observability.tf", "openbao.tf"] {
        let text = read(&format!("deploy/tofu/modules/sigillr/{file}"));
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            for (at, _) in line.match_indices("SIGILLR_") {
                let rest = &line[at..];
                let end = rest
                    .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                    .unwrap_or(rest.len());
                let name = &rest[..end];
                if !rest[end..].trim_start().starts_with('=')
                    || rest[end..].trim_start().starts_with("==")
                {
                    continue;
                }
                if secrets.contains(name) || name.starts_with("SIGILLR_SYNC_") {
                    continue;
                }
                assert!(
                    any_switch.contains(&format!("\"{name}\"")),
                    "{file} writes {name}, which module_rows_any_switch does not list"
                );
            }
        }
    }
    assert!(
        main.contains("condition     = length(local.extra_settings_taken) == 0"),
        "the extra_settings_taken precondition is missing"
    );
    assert!(
        read("deploy/tofu/envs/example/main.tf").contains("extra_settings = var.extra_settings"),
        "the example environment does not pass extra_settings"
    );
    assert!(
        read("deploy/tofu/envs/example/terraform.tfvars.example").contains("# extra_settings"),
        "terraform.tfvars.example does not show extra_settings"
    );
    module_tofu_test("extra_settings.tftest.hcl");
}

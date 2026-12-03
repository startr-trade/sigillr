//! MNT-008: the sizing, the measurement set and the capacity alerts agree with the guide's sizing
//! page, which is the one statement of the figures, the sizing and the alert thresholds.

use sigillr_archtest::{read, repo_root};

/// The body of `variable "<name>" {` in a variables file, braces balanced.
fn tf_variable<'a>(vars: &'a str, name: &str) -> Option<&'a str> {
    let start = vars.find(&format!("variable \"{name}\" {{"))?;
    let body = &vars[start..];
    let mut depth = 0usize;
    for (i, c) in body.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&body[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// The text of a `<name> = "<value>"` line inside `body`, the first one.
fn tf_value<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    body.lines().find_map(|l| {
        let l = l.trim();
        let rest = l.strip_prefix(name)?.trim_start().strip_prefix('=')?.trim();
        rest.strip_prefix('"')?.split('"').next()
    })
}

/// The six-line `resources:` block both the Deployment and the migration Job carry today, as the
/// module's anchor names it.
const RESOURCES_ANCHOR: &str = "          resources:\n            requests:\n              cpu: 100m\n              memory: 128Mi\n            limits:\n              memory: 512Mi\n";
/// The registry claim's size line.
const VOLUME_ANCHOR: &str = "      storage: 1Gi\n";

/// R-4. The module has the four sizing variables, and each default equals the value in the
/// manifest it replaces, so an apply without them changes nothing.
#[test]
fn tofu_module_sets_sizing_variables() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let deployment = read("deploy/k8s/deployment.yaml");
    let migrate = read("deploy/k8s/migrate-job.yaml");
    let pvc = read("deploy/k8s/pvc.yaml");
    for (name, manifest) in [
        ("server_resources", &deployment),
        ("migrate_resources", &migrate),
    ] {
        let body = tf_variable(&vars, name).unwrap_or_else(|| panic!("no variable {name}"));
        let default = &body[body.find("default").expect("a default")..];
        let inline = |key: &str| -> Vec<&str> {
            let pat = format!("{key} = \"");
            default
                .lines()
                .filter_map(|l| {
                    let i = l.find(&pat)?;
                    l[i + pat.len()..].split('"').next()
                })
                .collect()
        };
        assert_eq!(inline("cpu"), ["100m"], "{name}: one CPU value, a request");
        let memories = inline("memory");
        assert_eq!(
            memories,
            ["128Mi", "512Mi"],
            "{name}: request then limit memory"
        );
        let block = format!(
            "          resources:\n            requests:\n              cpu: {}\n              memory: {}\n            limits:\n              memory: {}\n",
            "100m", memories[0], memories[1]
        );
        assert!(
            manifest.contains(&block),
            "{name}'s default differs from its manifest"
        );
    }
    let size = tf_variable(&vars, "registry_volume_size").expect("registry_volume_size");
    assert_eq!(tf_value(size, "default"), Some("1Gi"));
    assert!(
        pvc.contains(&format!("      storage: {}\n", "1Gi")),
        "pvc.yaml's size"
    );
    let class = tf_variable(&vars, "registry_storage_class").expect("registry_storage_class");
    assert_eq!(tf_value(class, "default"), Some(""));
    assert!(
        !pvc.contains("storageClassName"),
        "pvc.yaml names no class: the default is the cluster's"
    );

    let main = read("deploy/tofu/modules/sigillr/main.tf");
    for needle in [
        "var.server_resources",
        "var.migrate_resources",
        "var.registry_volume_size",
        "storageClassName = var.registry_storage_class",
        "manifest   = local.registry_pvc",
    ] {
        assert!(main.contains(needle), "main.tf lacks `{needle}`");
    }
    // The example environment passes them through and shows the measured values.
    let example = read("deploy/tofu/envs/example/main.tf");
    let tfvars = read("deploy/tofu/envs/example/terraform.tfvars.example");
    for name in [
        "server_resources",
        "migrate_resources",
        "registry_volume_size",
        "registry_storage_class",
    ] {
        assert!(
            example.contains(&format!("= var.{name}")),
            "envs/example does not pass {name}"
        );
        assert!(
            tfvars.contains(&format!("# {name}")),
            "the tfvars example lacks {name}"
        );
    }
    assert!(tfvars.contains("Measured sizing for one arm64 node (see the guide's sizing page)"));
}

/// R-4. Each anchor block the module replaces occurs exactly once in its manifest, so a
/// reformatted manifest cannot silently skip the sizing.
#[test]
fn sizing_anchors_exist_once() {
    let main = read("deploy/tofu/modules/sigillr/main.tf");
    let escaped = |s: &str| s.replace('\n', "\\n");
    assert!(
        main.contains(&format!(
            "sizing_anchor = \"{}\"",
            escaped(RESOURCES_ANCHOR)
        )),
        "main.tf's resources anchor is not the expected block"
    );
    assert!(
        main.contains(&format!(
            "registry_volume_anchor = \"{}\"",
            escaped(VOLUME_ANCHOR)
        )),
        "main.tf's volume anchor is not the expected line"
    );
    for (file, anchor) in [
        ("deploy/k8s/deployment.yaml", RESOURCES_ANCHOR),
        ("deploy/k8s/migrate-job.yaml", RESOURCES_ANCHOR),
        ("deploy/k8s/pvc.yaml", VOLUME_ANCHOR),
    ] {
        assert_eq!(
            read(file).matches(anchor).count(),
            1,
            "{file}: the sizing anchor must occur exactly once"
        );
    }
}

/// The files of `deploy/measure`, by name and text.
fn measure_manifests() -> Vec<(String, String)> {
    let dir = repo_root().join("deploy/measure");
    let mut out: Vec<(String, String)> = std::fs::read_dir(&dir)
        .expect("deploy/measure")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).expect("manifest"),
            )
        })
        .collect();
    out.sort();
    out
}

/// R-1. Every measurement manifest is in the namespace the script fills in, pins every image by
/// digest, turns service links off in every pod, and creates nothing outside the namespace.
#[test]
fn measure_manifests_are_namespaced_and_pinned() {
    let files = measure_manifests();
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "bench-job.yaml",
            "bench-scratch-pvc.yaml",
            "load.yaml",
            "metrics.yaml"
        ]
    );
    for (name, text) in &files {
        for doc in text.split("\n---\n") {
            let kind = doc
                .lines()
                .find_map(|l| l.strip_prefix("kind: "))
                .unwrap_or_else(|| panic!("{name}: a document without a kind"));
            assert!(
                doc.contains("namespace: SIGILLR_MEASURE_NAMESPACE\n"),
                "{name} {kind}: not in the measurement namespace"
            );
            for bad in [
                "type: LoadBalancer",
                "kind: StorageClass",
                "kind: Node",
                "kind: ClusterRole",
                "kind: Namespace",
                "hostNetwork",
                "hostPath",
            ] {
                assert!(!doc.contains(bad), "{name} {kind}: has `{bad}`");
            }
            if matches!(kind, "Pod" | "Deployment" | "Job") {
                assert!(
                    doc.contains("enableServiceLinks: false"),
                    "{name} {kind}: service links on"
                );
            }
            for image in doc.lines().filter_map(|l| l.trim().strip_prefix("image: ")) {
                assert!(
                    image.contains("@sha256:"),
                    "{name}: `{image}` is not pinned by digest"
                );
            }
        }
    }
    // MNT-012: the container template of the bench set Job is pinned, non-root, read-only and has
    // requests; the Job document it is rendered into has the two marker lines.
    let tpl = read("deploy/measure/bench-container.tpl");
    for needle in [
        "image: BENCH_IMAGE@sha256:BENCH_DIGEST",
        "runAsNonRoot: true",
        "readOnlyRootFilesystem: true",
        "allowPrivilegeEscalation: false",
        "drop: [\"ALL\"]",
        "requests:",
        "BENCH_ENV\n",
        "BENCH_PG\n",
    ] {
        assert!(tpl.contains(needle), "bench-container.tpl lacks `{needle}`");
    }
    for bad in ["hostNetwork", "hostPath", "privileged: true"] {
        assert!(!tpl.contains(bad), "bench-container.tpl has `{bad}`");
    }
    let jobs = files
        .iter()
        .find(|(n, _)| n == "bench-job.yaml")
        .expect("bench-job.yaml");
    let set_job = jobs
        .1
        .split("\n---\n")
        .find(|d| d.contains("name: sigillr-measure-bench-set\n"))
        .expect("the bench set Job");
    assert!(set_job.contains("\nBENCH_CONTAINERS\n"));
    assert!(set_job.contains("\nBENCH_VOLUMES"));
    assert!(set_job.contains("automountServiceAccountToken: false"));
}

/// R-1. `measure-cluster.sh selftest` renders its fixture into the expected report and checks its
/// verdicts, with no cluster. The script is a Unix tool (bash, coreutils); it is run where `bash`
/// is, and skipped where it is missing.
#[cfg(unix)]
#[test]
fn measure_script_selftest_passes() {
    let out = match sigillr_testkit::tool::run_tool(
        std::process::Command::new("bash")
            .arg("scripts/measure-cluster.sh")
            .arg("selftest")
            .current_dir(repo_root()),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    ) {
        Ok(out) => out,
        Err(e) => {
            println!("measure_script_selftest_passes: skipped, no bash: {e}");
            return;
        }
    };
    assert!(
        out.status.success(),
        "selftest failed:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    // The fixture holds the check step's lines.
    let fixture = read("scripts/measure-fixtures/results.tsv");
    for c in ["C-1", "C-2", "C-3", "C-4", "C-5", "C-6"] {
        assert!(
            fixture.lines().any(|l| l.starts_with(&format!("{c}\t"))),
            "the fixture lacks {c}"
        );
    }
}

/// R-1. `make bench-arm64` runs `scripts/bench-arm64.sh` under the heavy lock; the script takes
/// the builder from the Dockerfile's `chef` line, builds the benches without running them, reads
/// cargo's JSON messages, and runs no emulator.
#[test]
fn bench_arm64_builds_in_bookworm_without_emulation() {
    let make = read("Makefile");
    let target = make
        .split("\nbench-arm64:")
        .nth(1)
        .expect("a bench-arm64 target");
    let recipe = target.lines().nth(1).unwrap_or_default();
    assert_eq!(recipe.trim(), "$(HEAVY_EXCL) scripts/bench-arm64.sh");
    let script = read("scripts/bench-arm64.sh");
    assert!(script.contains("sed -n 's/^FROM \\([^ ]*\\) AS chef$/\\1/p' Dockerfile"));
    for needle in [
        "cargo bench --no-run --locked --message-format=json --target aarch64-unknown-linux-gnu",
        "CARGO_TARGET_DIR=target/arm64-bench",
        "\"compiler-artifact\"",
        "index(\"bench\")",
        "libgcc_s.so.1",
        "sigillr-bench:dev-arm64",
    ] {
        assert!(script.contains(needle), "bench-arm64.sh lacks `{needle}`");
    }
    let lower = script.to_lowercase();
    for bad in ["qemu", "binfmt"] {
        assert!(!lower.contains(bad), "bench-arm64.sh names {bad}");
    }
    for l in script.lines().filter(|l| l.contains("docker run")) {
        assert!(!l.contains("--platform"), "`docker run --platform`: {l}");
    }
    assert!(
        !script
            .lines()
            .any(|l| l.trim_start().starts_with("docker push")),
        "it pushes nothing (it only prints the push command)"
    );
}

/// The rows of the first table under `## <heading>` of a markdown page, as cells.
fn table(page: &str, heading: &str) -> Vec<Vec<String>> {
    let start = page
        .find(&format!("\n## {heading}\n"))
        .unwrap_or_else(|| panic!("no section {heading}"));
    let body = &page[start + 1..];
    let body = &body[..body[3..].find("\n## ").map_or(body.len(), |i| i + 3)];
    body.lines()
        .skip_while(|l| !l.starts_with('|'))
        .take_while(|l| l.starts_with('|'))
        .skip(2)
        .map(|l| {
            l.trim_matches('|')
                .split(" | ")
                .map(|c| c.trim().to_string())
                .collect()
        })
        .collect()
}

/// The figures table's column index of `name`.
fn column(page: &str, heading: &str, name: &str) -> usize {
    let start = page.find(&format!("\n## {heading}\n")).expect("section");
    let header = page[start..]
        .lines()
        .find(|l| l.starts_with('|'))
        .expect("a table");
    header
        .trim_matches('|')
        .split(" | ")
        .position(|c| c.trim() == name)
        .unwrap_or_else(|| panic!("{heading}: no column {name}"))
}

/// R-3. Every figure the guide states says where it was measured (architecture first) and when.
/// A row not yet measured claims no place and no date.
#[test]
fn guide_sizing_figures_say_where_measured() {
    let page = read("docs/guide/sizing.md");
    let rows = table(&page, "Figures");
    // FTR-025 adds F-21 and F-22
    assert_eq!(rows.len(), 22, "one row per planned figure");
    let value = column(&page, "Figures", "Value");
    let place = column(&page, "Figures", "Measured on");
    let date = column(&page, "Figures", "Date");
    for row in &rows {
        let id = &row[0];
        if row[value] == "not yet measured" {
            assert_eq!(
                (row[place].as_str(), row[date].as_str()),
                ("-", "-"),
                "{id} is not measured but names a place or date"
            );
            continue;
        }
        assert!(
            row[place].starts_with("arm64") || row[place].starts_with("x86_64"),
            "{id}: `Measured on` must start with arm64 or x86_64: {}",
            row[place]
        );
        let d = row[date].as_bytes();
        assert!(
            d.len() == 10
                && d.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 {
                    *c == b'-'
                } else {
                    c.is_ascii_digit()
                }),
            "{id}: Date must be YYYY-MM-DD: {}",
            row[date]
        );
    }
}

/// R-8. The running page says how to check the load balancer, the database TLS mode and the
/// object store, and links the sizing page.
#[test]
fn guide_cluster_checks_name_each_requirement() {
    let page = read("docs/guide/running.md");
    let start = page
        .find("\n### Checking the cluster\n")
        .expect("running.md has \"Checking the cluster\"");
    let provide = page
        .find("\n### What the cluster must provide\n")
        .expect("the requirements table");
    assert!(
        provide < start,
        "it follows \"What the cluster must provide\""
    );
    let body = &page[start + 1..];
    let body = &body[..body[4..].find("\n### ").map_or(body.len(), |i| i + 4)];
    for needle in [
        "load-balancer-type: \"nlb\"",
        "externalTrafficPolicy: Local",
        "verify-full",
        "NetworkPolicy",
        "GetObjectRetention",
        "COMPLIANCE",
        "(sizing.md",
    ] {
        assert!(
            body.contains(needle),
            "Checking the cluster lacks `{needle}`"
        );
    }
}

/// The number after the last `>` of an expression.
fn threshold_of(expr: &str) -> f64 {
    expr.rsplit('>')
        .next()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or_else(|| panic!("no threshold after the last `>` in `{expr}`"))
}

/// R-7. Each alert of the group `sigillr-capacity` has the threshold the guide's alert table
/// states, and the table lists exactly the group's alerts.
#[test]
fn alert_thresholds_match_sizing_page() {
    let rules = read("deploy/alerts/sigillr.rules.yaml");
    let start = rules
        .find("  - name: sigillr-capacity")
        .expect("the sigillr-capacity group");
    let group = &rules[start + 4..];
    let group = &group[..group.find("\n  - name: ").unwrap_or(group.len())];
    let mut alerts: Vec<(String, f64)> = Vec::new();
    let mut name = None;
    for l in group.lines() {
        let l = l.trim();
        if let Some(n) = l.strip_prefix("- alert: ") {
            name = Some(n.trim().to_string());
        } else if let Some(e) = l.strip_prefix("expr: ") {
            let n = name.take().expect("an expr follows its alert");
            alerts.push((n, threshold_of(e)));
        }
    }
    assert_eq!(alerts.len(), 7, "seven capacity alerts: {alerts:?}");

    let page = read("docs/guide/sizing.md");
    let rows = table(&page, "Alerts");
    let threshold = column(&page, "Alerts", "Threshold");
    let guide: Vec<(String, f64)> = rows
        .iter()
        .map(|r| {
            (
                r[0].trim_matches('`').to_string(),
                r[threshold]
                    .split_whitespace()
                    .next()
                    .and_then(|t| t.parse().ok())
                    .unwrap_or_else(|| panic!("{}: no threshold number", r[0])),
            )
        })
        .collect();
    assert_eq!(guide.len(), alerts.len(), "the guide's alert table");
    for (alert, t) in &alerts {
        let (_, g) = guide
            .iter()
            .find(|(n, _)| n == alert)
            .unwrap_or_else(|| panic!("the guide's alert table lacks {alert}"));
        assert!(
            (g - t).abs() < 1e-12,
            "{alert}: rules say {t}, the guide says {g}"
        );
    }
}

/// R-1. The script emits exactly the figure ids of the guide's plan table.
#[test]
fn measure_script_covers_every_planned_figure() {
    let page = read("docs/guide/sizing.md");
    let mut planned: Vec<String> = table(&page, "Figures")
        .into_iter()
        .map(|r| r[0].clone())
        .collect();
    planned.sort();
    // FTR-025 adds F-21 and F-22
    let want: Vec<String> = (1..=22).map(|i| format!("F-{i:02}")).collect();
    assert_eq!(planned, want, "the plan table's ids");

    let script = read("scripts/measure-cluster.sh");
    let mut emitted: Vec<String> = Vec::new();
    for call in ["emit F-", "fail_figure F-"] {
        let mut rest = script.as_str();
        while let Some(i) = rest.find(call) {
            let id: String = rest[i + call.len() - 2..].chars().take(4).collect();
            emitted.push(id);
            rest = &rest[i + call.len()..];
        }
    }
    emitted.sort();
    emitted.dedup();
    assert_eq!(
        emitted, planned,
        "the figure ids the script emits differ from the plan"
    );
}

/// The module's `observability_lgtm` applies otel-lgtm at the observability check's pin, admits
/// OTLP only from Sigillr's server pods, and points Sigillr's exporter at it (MNT-008, the
/// person's decision of 2026-11-30).
#[test]
fn lgtm_option_is_pinned_and_wired() {
    let lgtm = read("deploy/k8s/observability/otel-lgtm.yaml");
    let pin = read("crates/sigillr/tests/all/obs/lgtm.rs");
    let digest = pin
        .split("grafana/otel-lgtm@")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .expect("the observability check's pin");
    assert!(lgtm.contains(&format!("image: docker.io/grafana/otel-lgtm@{digest}\n")));
    let policy = lgtm
        .split("\n---\n")
        .find(|d| d.contains("kind: NetworkPolicy"))
        .expect("a NetworkPolicy");
    let otlp = policy.split("- from:").nth(1).expect("an ingress rule");
    assert!(
        otlp.contains("app.kubernetes.io/component: server")
            && otlp.contains("port: 4317")
            && !otlp.contains("port: 3000"),
        "4317 is admitted from the server pods only"
    );
    assert!(!lgtm.contains("LoadBalancer") && !lgtm.contains("NodePort"));
    let tf = read("deploy/tofu/modules/sigillr/observability.tf");
    assert!(tf.contains("var.observability_lgtm ?"));
    assert!(
        tf.contains("OTEL_EXPORTER_OTLP_ENDPOINT = \"http://otel-lgtm.${var.namespace}.svc:4317\"")
    );
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let body = tf_variable(&vars, "observability_lgtm").expect("observability_lgtm");
    assert!(body.contains("default     = false"));
    assert!(read("deploy/tofu/modules/sigillr/main.tf").contains("local.lgtm_rows"));
}

/// FTR-024 R-4. The apply waits for the migration Job (the resource `kubernetes_manifest.migrate`)
/// for `migrate_timeout`, 60 minutes by default; the timeouts of the other manifests are not asked
/// about.
#[test]
fn tofu_waits_for_migration_by_variable() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let var = tf_variable(&vars, "migrate_timeout").expect("variable migrate_timeout");
    assert_eq!(tf_value(var, "default"), Some("60m"));
    assert!(var.contains("^[0-9]+[mh]$"), "the value is validated");

    let main = read("deploy/tofu/modules/sigillr/main.tf");
    let start = main
        .find("resource \"kubernetes_manifest\" \"migrate\" {")
        .expect("resource migrate");
    let body = &main[start..];
    let end = body[1..].find("\nresource ").map_or(body.len(), |i| i + 1);
    let body = &body[..end];
    let timeouts = &body[body.find("timeouts {").expect("a timeouts block")..];
    let timeouts = &timeouts[..timeouts.find('}').expect("the block ends")];
    for field in ["create", "update"] {
        let line = timeouts
            .lines()
            .find(|l| l.trim_start().starts_with(field))
            .unwrap_or_else(|| panic!("timeouts sets {field}"));
        assert!(
            line.contains("var.migrate_timeout"),
            "{field} is not the variable: {line}"
        );
    }
}

/// FTR-024 R-4. The Deployment's startup and liveness probes run the live check, so a long index
/// build is never killed while it makes progress, and its readiness probe runs the ready check.
#[test]
fn deployment_probes_tolerate_a_long_build() {
    let yaml = read("deploy/k8s/deployment.yaml");
    let command_of = |probe: &str| -> String {
        let start = yaml
            .find(&format!("{probe}:"))
            .unwrap_or_else(|| panic!("the Deployment has a {probe}"));
        yaml[start..]
            .lines()
            .find(|l| l.trim_start().starts_with("command:"))
            .unwrap_or_else(|| panic!("{probe} has a command"))
            .trim()
            .to_owned()
    };
    for probe in ["startupProbe", "livenessProbe"] {
        assert_eq!(
            command_of(probe),
            r#"command: ["/sigillr", "healthcheck", "--live"]"#,
            "{probe} runs the live check"
        );
    }
    assert_eq!(
        command_of("readinessProbe"),
        r#"command: ["/sigillr", "healthcheck"]"#,
        "readinessProbe runs the ready check"
    );
    assert!(
        !yaml.contains("initialDelaySeconds: 30"),
        "the startup probe covers the start, so liveness has no initial delay"
    );
}

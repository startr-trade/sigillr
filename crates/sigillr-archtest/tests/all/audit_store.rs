//! FTR-026: the audit store in the namespace (versitygw with object lock): its manifests are
//! pinned and isolated (R-1), and the OpenTofu module applies it only with `audit_store`, before
//! the server, and never deletes its volume (R-2).

use sigillr_archtest::read;

const DIR: &str = "deploy/k8s/audit-store";
const FILES: [&str; 6] = [
    "pvc",
    "deployment",
    "service",
    "networkpolicy",
    "init-job",
    "verify-job",
];

/// The digest the audit tests pin (`IMAGE` in the versitygw harness).
fn harness_digest() -> String {
    let h = read("crates/sigillr-audit/tests/all/support/versitygw.rs");
    let at = h
        .find("versity/versitygw@sha256:")
        .expect("IMAGE in the harness");
    let rest = &h[at + "versity/versitygw@".len()..];
    rest[..rest.find('"').expect("end of IMAGE")].to_owned()
}

fn manifest(name: &str) -> String {
    read(&format!("{DIR}/{name}.yaml"))
}

/// The non-comment lines of `text`, trimmed and joined by one space.
fn collapsed(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The components a `from:` list admits (`app.kubernetes.io/component: <c>` after each
/// `app.kubernetes.io/name: sigillr`), in order.
fn admitted(rule: &str) -> Vec<String> {
    rule.split("- podSelector: matchLabels: ")
        .skip(1)
        .map(|sel| {
            assert!(
                sel.starts_with("app.kubernetes.io/name: sigillr app.kubernetes.io/component: "),
                "each admitted selector names sigillr and a component: {sel}"
            );
            sel["app.kubernetes.io/name: sigillr app.kubernetes.io/component: ".len()..]
                .split_whitespace()
                .next()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// FTR-026 R-1. The store runs the versitygw the audit tests use, by digest; Sigillr's own
/// images use the IMAGE_TAG sentinel; one replica with Recreate on its own claim; the Service is
/// ClusterIP on 7070 and 7080 only; the NetworkPolicy admits 7070 only from the server, set-up
/// and verify pods and 7080 only from the set-up Job; the set-up Job runs init-bucket with only
/// the root's secret key mounted; the verify Job uses the audit role; the server's Deployment
/// never reads the store's Secret.
#[test]
fn audit_store_manifests_are_pinned_and_isolated() {
    let pin = format!("docker.io/versity/versitygw:v1.11.0@{}", harness_digest());
    let mut vgw_images = 0;
    for f in FILES {
        let text = manifest(f);
        for image in text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("image: "))
        {
            let image = image.trim();
            if image.contains("versitygw") {
                assert_eq!(image, pin, "{f}.yaml: versitygw is not the harness's pin");
                vgw_images += 1;
            } else {
                assert_eq!(
                    image, "ghcr.io/startr-trade/sigillr:IMAGE_TAG",
                    "{f}.yaml: an image other than versitygw or sigillr's sentinel"
                );
            }
        }
    }
    assert_eq!(
        vgw_images, 3,
        "versitygw runs in the store's dirs and versitygw containers and the users step"
    );

    let dep = collapsed(&manifest("deployment"));
    for needle in [
        "replicas: 1",
        "strategy: type: Recreate",
        "claimName: sigillr-audit-store",
        "\"--iam-dir\", \"/vgw/iam\"",
        "\"--versioning-dir\", \"/vgw/versions\"",
        "\"--admin-port\", \":7080\"",
        "\"--health\", \"/health\"",
        "readinessProbe: httpGet: { path: /health, port: s3 }",
        "secretKeyRef: { name: sigillr-audit-store, key: root-access-key-id }",
        "secretKeyRef: { name: sigillr-audit-store, key: root-secret-access-key }",
    ] {
        assert!(dep.contains(needle), "deployment.yaml lacks `{needle}`");
    }

    let svc = collapsed(&manifest("service"));
    assert!(svc.contains("type: ClusterIP"), "the Service is ClusterIP");
    let ports: Vec<&str> = svc
        .split(" port: ")
        .skip(1)
        .filter_map(|p| p.split([',', ' ']).next())
        .collect();
    assert_eq!(
        ports,
        ["7070", "7080"],
        "the Service has exactly 7070 and 7080"
    );
    assert!(!svc.contains("LoadBalancer") && !svc.contains("NodePort"));

    let np = collapsed(&manifest("networkpolicy"));
    assert!(
        np.contains(
            "podSelector: matchLabels: app.kubernetes.io/name: sigillr app.kubernetes.io/component: audit-store policyTypes: [\"Ingress\"]"
        ),
        "the policy selects the store's pods, for ingress: {np}"
    );
    let rules: Vec<&str> = np
        .split("ingress: ")
        .nth(1)
        .unwrap()
        .split("- from: ")
        .skip(1)
        .collect();
    assert_eq!(rules.len(), 2, "two ingress rules: {np}");
    assert!(rules[0].contains("ports: - { protocol: TCP, port: 7070 }"));
    assert_eq!(
        admitted(rules[0]),
        ["server", "audit-store-init", "audit-verify"]
    );
    assert!(rules[1].contains("ports: - { protocol: TCP, port: 7080 }"));
    assert_eq!(admitted(rules[1]), ["audit-store-init"]);
    for (rule, port) in rules.iter().zip(["7070", "7080"]) {
        assert_eq!(
            rule.matches("port: ").count(),
            1,
            "rule for {port}: one port"
        );
    }

    let init = collapsed(&manifest("init-job"));
    assert!(
        init.contains("args: [\"audit\", \"init-bucket\", \"--writer\", \"$(WRITER_KEY_ID)\", \"--auditor\", \"$(AUDITOR_KEY_ID)\"]"),
        "the set-up Job runs init-bucket"
    );
    assert!(
        init.contains(
            "secretName: sigillr-audit-store items: - { key: root-secret-access-key, path: root-secret-access-key }"
        ),
        "the set-up Job mounts only the root's secret key"
    );
    assert_eq!(init.matches("secretName: ").count(), 1, "one Secret volume");
    assert!(init.contains("app.kubernetes.io/component: audit-store-init"));
    assert!(init.contains("name: sigillr-audit-store-init-IMAGE_TAG"));

    let verify = collapsed(&manifest("verify-job"));
    for needle in [
        "args: [\"audit\", \"verify\", \"--instance\", \"AUDIT_INSTANCE\"]",
        "secretKeyRef: { name: sigillr-audit-store, key: auditor-access-key-id }",
        "secretName: sigillr-audit-store items: - { key: auditor-secret-access-key, path: auditor-secret-access-key }",
        "value: /run/secrets/sigillr-audit-store/auditor-secret-access-key",
        "app.kubernetes.io/component: audit-verify",
    ] {
        assert!(verify.contains(needle), "verify-job.yaml lacks `{needle}`");
    }
    assert!(
        !verify.contains("root-"),
        "the verify Job never reads the root credential"
    );

    assert!(
        !read("deploy/k8s/deployment.yaml").contains("sigillr-audit-store"),
        "the server's Deployment never references the store's Secret"
    );
    let example = read("deploy/k8s/secrets.example.yaml");
    for key in [
        "root-access-key-id: \"\"",
        "root-secret-access-key: \"\"",
        "auditor-access-key-id: \"\"",
        "auditor-secret-access-key: \"\"",
    ] {
        assert!(example.contains(key), "secrets.example.yaml lacks {key}");
    }
}

/// The text of `variable "<name>" { … }` in `vars` (up to the next top-level `}`).
fn variable<'a>(vars: &'a str, name: &str) -> &'a str {
    let start = vars
        .find(&format!("variable \"{name}\" {{"))
        .unwrap_or_else(|| panic!("the module lacks variable {name}"));
    let end = vars[start..].find("\n}\n").expect("end of the variable") + start;
    &vars[start..end]
}

/// The text of `resource "kubernetes_manifest" "<name>" { … }` in `main`.
fn resource<'a>(main: &'a str, name: &str) -> &'a str {
    let start = main
        .find(&format!("resource \"kubernetes_manifest\" \"{name}\" {{"))
        .unwrap_or_else(|| panic!("the module lacks resource {name}"));
    let end = main[start..].find("\n}\n").expect("end of the resource") + start;
    &main[start..end]
}

/// The string literal after `<key> = "` in `text`.
fn literal<'a>(text: &'a str, key: &str) -> &'a str {
    let at = text
        .find(&format!("{key} = \""))
        .unwrap_or_else(|| panic!("no {key} literal in {text}"))
        + key.len()
        + 4;
    &text[at..at + text[at..].find('"').unwrap()]
}

/// The module's HCL string with `\n` escapes read back as newlines.
fn unescape(s: &str) -> String {
    s.replace("\\n", "\n")
}

/// FTR-026 R-2. The module's five variables have the manifests' defaults; every store resource
/// is counted on `audit_store`; the claim cannot be destroyed by an apply; the set-up Job waits
/// for Complete; the server's Deployment waits for it; the endpoint is an output; every text
/// anchor the module replaces is in the manifests (the resources block exactly once), so a
/// reformatted manifest cannot silently skip the wiring; the batch age is 60 s with the store.
#[test]
fn tofu_module_applies_audit_store() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let main = read("deploy/tofu/modules/sigillr/main.tf");
    let outputs = read("deploy/tofu/modules/sigillr/outputs.tf");

    assert!(variable(&vars, "audit_store").contains("default     = false"));
    assert!(
        variable(&vars, "audit_store_secret_name")
            .contains("default     = \"sigillr-audit-store\"")
    );
    assert!(variable(&vars, "audit_store_storage_class").contains("default     = \"\""));
    let pvc = manifest("pvc");
    let size = literal(variable(&vars, "audit_store_volume_size"), "default    ");
    assert!(
        pvc.contains(&format!("storage: {size}\n")),
        "audit_store_volume_size's default {size} is the claim's size"
    );
    let res = variable(&vars, "audit_store_resources");
    let dep = manifest("deployment");
    // The default object, in one line: requests 50m/64Mi, limits 256Mi.
    assert!(
        res.contains(
            "default = { requests = { cpu = \"50m\", memory = \"64Mi\" }, limits = { memory = \"256Mi\" } }"
        ),
        "audit_store_resources' default: {res}"
    );
    let anchor = unescape(literal(&main, "audit_store_resources_anchor"));
    assert_eq!(
        anchor,
        "          resources:\n            requests:\n              cpu: 50m\n              memory: 64Mi\n            limits:\n              memory: 256Mi\n"
    );
    assert_eq!(
        dep.matches(anchor.as_str()).count(),
        1,
        "the store container's resources block occurs exactly once in deployment.yaml"
    );

    // The Secret-name and namespace anchors are where the module expects them.
    for (f, anchor) in [
        (
            "deployment",
            "secretKeyRef: { name: sigillr-audit-store, key:",
        ),
        (
            "init-job",
            "secretKeyRef: { name: sigillr-audit-store, key:",
        ),
        ("init-job", "secretName: sigillr-audit-store\n"),
    ] {
        assert!(
            manifest(f).contains(anchor),
            "{f}.yaml lacks the anchor `{anchor}`"
        );
    }
    for f in ["pvc", "deployment", "service", "networkpolicy", "init-job"] {
        let text = manifest(f);
        assert_eq!(
            text.matches("namespace: sigillr\n").count(),
            1,
            "{f}.yaml: one namespace line"
        );
        // Every reference to the store's Secret goes through an anchor the module replaces.
        let refs = text.matches("sigillr-audit-store, key:").count()
            + text.matches("secretName: sigillr-audit-store\n").count();
        let all = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .filter(|l| {
                l.contains("secretKeyRef: { name: sigillr-audit-store")
                    || l.contains("secretName: sigillr-audit-store")
            })
            .count();
        assert_eq!(
            refs, all,
            "{f}.yaml: a Secret reference outside the anchors"
        );
    }
    for anchor in [
        "\"name: sigillr-audit-store, key:\", \"name: ${var.audit_store_secret_name}, key:\"",
        "\"secretName: sigillr-audit-store\\n\", \"secretName: ${var.audit_store_secret_name}\\n\"",
        "\"namespace: sigillr\\n\", \"namespace: ${var.namespace}\\n\"",
        "\"IMAGE_TAG\", var.image_tag",
        "file(\"${local.dir}/audit-store/${name}.yaml\")",
    ] {
        assert!(
            main.contains(anchor),
            "the module lacks the replacement {anchor}"
        );
    }
    assert!(
        main.contains(
            "audit_store_files = var.audit_store ? [\"pvc\", \"deployment\", \"service\", \"networkpolicy\", \"init-job\"] : []"
        ),
        "the module applies the five manifests (not verify-job) only with audit_store"
    );

    for name in [
        "audit_store_pvc",
        "audit_store_deployment",
        "audit_store_service",
        "audit_store_networkpolicy",
        "audit_store_init",
    ] {
        assert!(
            resource(&main, name).contains("count      = var.audit_store ? 1 : 0")
                || resource(&main, name).contains("count    = var.audit_store ? 1 : 0"),
            "{name} is counted on audit_store"
        );
    }
    // The store's Deployment and set-up Job are placed by node_selector, as the server is.
    assert!(
        main.contains("audit_store_placed_docs = [\"deployment\", \"init-job\"]")
            && main.contains(
                "length(var.node_selector) == 0 || !contains(local.audit_store_placed_docs, name)"
            ),
        "the store's Deployment and set-up Job take node_selector"
    );
    for name in ["audit_store_deployment", "audit_store_init"] {
        let doc = if name == "audit_store_init" {
            "init-job"
        } else {
            "deployment"
        };
        assert!(
            resource(&main, name).contains(&format!("local.audit_store_placed[\"{doc}\"]")),
            "{name} reads local.audit_store_placed"
        );
    }
    let claim = resource(&main, "audit_store_pvc");
    assert!(
        claim.contains("lifecycle {\n    prevent_destroy = true\n  }"),
        "the claim has prevent_destroy"
    );
    assert!(resource(&main, "audit_store_deployment").contains("rollout = true"));
    let init = resource(&main, "audit_store_init");
    assert!(
        init.contains("type   = \"Complete\"") && init.contains("status = \"True\""),
        "the set-up Job waits for Complete"
    );
    for dep in [
        "kubernetes_manifest.configmap",
        "kubernetes_manifest.audit_store_pvc",
        "kubernetes_manifest.audit_store_deployment",
        "kubernetes_manifest.audit_store_service",
        "kubernetes_manifest.audit_store_networkpolicy",
    ] {
        assert!(init.contains(dep), "the set-up Job depends on {dep}");
    }
    let server = resource(&main, "deployment");
    assert!(
        server.contains("kubernetes_manifest.audit_store_init"),
        "the server's Deployment waits for the set-up Job"
    );
    assert!(
        main.contains(
            "audit_store_rows = var.audit_store ? { SIGILLR_AUDIT_BATCH_MAX_AGE = \"60s\" } : {}"
        ) && main.contains("local.transit_rows), local.audit_store_rows)"),
        "the ConfigMap gets the 60 s batch age with the store only"
    );
    assert!(
        outputs.contains("output \"audit_store_endpoint\"")
            && outputs.contains(
                "var.audit_store ? \"http://sigillr-audit-store.${var.namespace}.svc.cluster.local:7070\" : null"
            ),
        "the endpoint output"
    );

    let example = read("deploy/tofu/envs/example/main.tf");
    for line in [
        "audit_store               = var.audit_store",
        "audit_store_storage_class = var.audit_store_storage_class",
    ] {
        assert!(
            example.contains(line),
            "the example environment lacks `{line}`"
        );
    }
    assert!(
        read("deploy/tofu/envs/example/terraform.tfvars.example")
            .contains("# audit_store               = true"),
        "the tfvars example shows audit_store commented"
    );
}

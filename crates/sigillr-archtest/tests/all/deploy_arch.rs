//! The deploy files assume no processor; the OpenTofu module places pods by a node selector
//! (FTR-023 R-8).

use sigillr_archtest::{read, repo_root};
use std::path::Path;

/// Every file under `dir` (recursively) whose name ends in one of `exts`, as repository paths.
fn files(dir: &Path, exts: &[&str], out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            // Provider caches and local state are not deploy files.
            if name != ".terraform" && name != "state" {
                files(&path, exts, out);
            }
        } else if exts.iter().any(|e| name.ends_with(e)) {
            let rel = path
                .strip_prefix(repo_root())
                .expect("under the repository")
                .to_string_lossy()
                .into_owned();
            out.push(rel);
        }
    }
}

/// The two places R-8 lets a deploy file name an architecture: the OpenBao kms-oci plugin's
/// per-platform SHA-256 pins (`kms_oci_plugin_sha256` in the module's openbao.tf) and the setting
/// that picks one (`variable "openbao_platform"` in its variables.tf, with its default and
/// validation). They pin a third-party binary per platform, chosen by a setting, which is what
/// R-8 allows: where an architecture is needed, it is a setting. As byte ranges of `text`.
fn architecture_allowed(path: &str, text: &str) -> Vec<(usize, usize)> {
    let block = |open: &str, close: &str| {
        text.find(open).map(|s| {
            let e = text[s..]
                .find(close)
                .map_or(text.len(), |e| s + e + close.len());
            (s, e)
        })
    };
    // the walk gives `\` paths on Windows
    let path = path.replace('\\', "/");
    let span = if path.ends_with("deploy/tofu/modules/sigillr/variables.tf") {
        block("variable \"openbao_platform\" {", "\n}")
    } else if path.ends_with("deploy/tofu/modules/sigillr/openbao.tf") {
        block("kms_oci_plugin_sha256 = {", "\n  }")
    } else {
        None
    };
    span.into_iter().collect()
}

/// The lines of `text` (the file at `path`) that name a processor architecture or pin a compose
/// `platform:`, outside comments, descriptions and the two allowed places.
fn architecture_findings(path: &str, text: &str) -> Vec<String> {
    let allowed = architecture_allowed(path, text);
    let mut found = vec![];
    let mut at = 0;
    for (i, line) in text.lines().enumerate() {
        let offset = at;
        at += line.len() + 1;
        let t = line.trim_start();
        if t.starts_with('#') || line.contains("description") {
            continue;
        }
        if allowed.iter().any(|&(s, e)| offset >= s && offset < e) {
            continue;
        }
        for word in ["kubernetes.io/arch", "amd64", "arm64", "x86_64", "aarch64"] {
            if line.contains(word) {
                found.push(format!("{path}:{} names `{word}`: {line}", i + 1));
            }
        }
        if t.starts_with("platform:") {
            found.push(format!("{path}:{} pins a compose platform: {line}", i + 1));
        }
    }
    found
}

/// R-8. No file under `deploy/k8s`, `deploy/kind`, `deploy/quickstart` or `deploy/tofu` names a
/// processor architecture or a compose `platform:` key, outside descriptions, comments and the
/// OpenBao plugin's platform setting and pins (`architecture_allowed`): the image runs on
/// linux/amd64 and linux/arm64, and a node selector is the operator's setting.
#[test]
fn deploy_files_carry_no_architecture() {
    let root = repo_root();
    let mut paths = vec![];
    for dir in [
        "deploy/k8s",
        "deploy/kind",
        "deploy/quickstart",
        "deploy/tofu",
    ] {
        files(
            &root.join(dir),
            &[".yaml", ".yml", ".tf", ".example"],
            &mut paths,
        );
    }
    assert!(
        paths.iter().any(|p| p.ends_with(".tf")) && paths.iter().any(|p| p.ends_with(".yaml")),
        "the deploy files were found: {paths:?}"
    );
    let mut found = vec![];
    for path in &paths {
        found.extend(architecture_findings(path, &read(path)));
    }
    assert!(found.is_empty(), "{found:#?}");

    // the rule itself: the two allowed places pass, and only there
    let vars = "variable \"openbao_platform\" {\n  default     = \"linux/arm64\"\n  validation {\n    condition     = contains([\"linux/arm64\", \"linux/amd64\"], var.openbao_platform)\n  }\n}\n";
    let module_vars = "deploy/tofu/modules/sigillr/variables.tf";
    assert!(architecture_findings(module_vars, vars).is_empty());
    let pins = "locals {\n  kms_oci_plugin_sha256 = {\n    \"linux/amd64\" = \"e0\"\n    \"linux/arm64\" = \"bc\"\n  }\n}\n";
    let openbao_tf = "deploy/tofu/modules/sigillr/openbao.tf";
    assert!(architecture_findings(openbao_tf, pins).is_empty());
    // an architecture anywhere else is caught: a manifest, another variable, the same file
    // outside the pins, or the same text in another file
    let manifest = "spec:\n  nodeSelector:\n    kubernetes.io/arch: arm64\n";
    assert_eq!(
        architecture_findings("deploy/k8s/deployment.yaml", manifest).len(),
        2
    );
    let other = format!("{vars}variable \"other\" {{\n  default = \"linux/amd64\"\n}}\n");
    assert_eq!(architecture_findings(module_vars, &other).len(), 1);
    let outside = format!("{pins}locals {{\n  arch = \"arm64\"\n}}\n");
    assert_eq!(architecture_findings(openbao_tf, &outside).len(), 1);
    assert_eq!(
        architecture_findings("deploy/tofu/modules/sigillr/main.tf", pins).len(),
        2
    );
    assert_eq!(
        architecture_findings("deploy/quickstart/compose.yaml", "    platform: linux/x\n").len(),
        1
    );
    // the same on Windows, where the walk gives `\` paths (DEF-030 R-4)
    let module_vars_win = r"deploy\tofu\modules\sigillr\variables.tf";
    assert!(architecture_findings(module_vars_win, vars).is_empty());
    let openbao_tf_win = r"deploy\tofu\modules\sigillr\openbao.tf";
    assert!(architecture_findings(openbao_tf_win, pins).is_empty());
    assert_eq!(architecture_findings(openbao_tf_win, &outside).len(), 1);
}

/// The body of `variable "<name>" { … }` in a `.tf` file (up to the closing `}` at column 0).
fn tf_variable<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("variable \"{name}\" {{"))?;
    let body = &text[start..];
    let end = body.find("\n}").map_or(body.len(), |e| e + 2);
    Some(&body[..end])
}

/// R-8. The module's `node_selector` is a `map(string)` defaulting to `{}`; `local.placed` sets
/// `nodeSelector = var.node_selector` for exactly the server's Deployment, the migration Job and
/// the development registry-init Job; those three resources read `local.placed`; and the example
/// environment passes the variable through.
#[test]
fn tofu_module_applies_node_selector() {
    let vars = read("deploy/tofu/modules/sigillr/variables.tf");
    let var = tf_variable(&vars, "node_selector").expect("the module declares node_selector");
    assert!(var.contains("type        = map(string)"), "{var}");
    assert!(var.contains("default     = {}"), "{var}");

    let main = read("deploy/tofu/modules/sigillr/main.tf");
    assert!(
        main.contains(r#"placed_docs = concat(["deployment", "migrate-job"], local.dev_files)"#),
        "local.placed_docs names exactly the Deployment, the migration Job and, with dev_postgres, \
         the registry-init Job (local.dev_files)"
    );
    let placed = main
        .find("  placed = { for name, d in local.doc : name => yamldecode(")
        .expect("a local `placed` over local.doc");
    let block = &main[placed..];
    let block = &block[..block.find("\n  ) }").expect("placed ends") + 1];
    assert!(
        block.contains("length(var.node_selector) == 0 || !contains(local.placed_docs, name)")
            && block.contains("nodeSelector = var.node_selector"),
        "placed adds nodeSelector only for the placed documents and a non-empty selector:\n{block}"
    );
    for (what, needle) in [
        (
            "registry_init",
            "registry_init = [for n in local.dev_files : local.placed[n]]",
        ),
        ("migrate", r#"manifest = local.placed["migrate-job"]"#),
        ("deployment", r#"manifest   = local.placed["deployment"]"#),
    ] {
        assert!(main.contains(needle), "{what} reads local.placed");
    }
    for doc in ["deployment", "migrate-job"] {
        assert!(
            !main.contains(&format!("manifest = local.doc[\"{doc}\"]"))
                && !main.contains(&format!("manifest   = local.doc[\"{doc}\"]")),
            "the {doc} resource still reads local.doc"
        );
    }

    let env_vars = read("deploy/tofu/envs/example/variables.tf");
    let env_var =
        tf_variable(&env_vars, "node_selector").expect("the example declares node_selector");
    assert!(env_var.contains("map(string)") && env_var.contains("default     = {}"));
    let env_main = read("deploy/tofu/envs/example/main.tf");
    assert!(
        env_main
            .lines()
            .any(|l| l.split_whitespace().collect::<Vec<_>>()
                == ["node_selector", "=", "var.node_selector"]),
        "the example environment passes node_selector to the module"
    );
    assert!(
        read("deploy/tofu/envs/example/terraform.tfvars.example")
            .contains(r#"# node_selector = { "kubernetes.io/arch" = "arm64" }"#)
    );
}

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

/// R-8. No file under `deploy/k8s`, `deploy/kind`, `deploy/quickstart` or `deploy/tofu` names a
/// processor architecture or a compose `platform:` key, outside descriptions and comments: the
/// image runs on linux/amd64 and linux/arm64, and a node selector is the operator's setting.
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
    for path in &paths {
        for (i, line) in read(path).lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with('#') || line.contains("description") {
                continue;
            }
            for word in ["kubernetes.io/arch", "amd64", "arm64", "x86_64", "aarch64"] {
                assert!(
                    !line.contains(word),
                    "{path}:{} names `{word}`: {line}",
                    i + 1
                );
            }
            assert!(
                !t.starts_with("platform:"),
                "{path}:{} pins a compose platform: {line}",
                i + 1
            );
        }
    }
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

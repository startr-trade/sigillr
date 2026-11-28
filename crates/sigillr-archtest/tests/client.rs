//! `sigillr-client` keeps a small normal dependency tree (FTR-004): no async runtime, no HTTP
//! stack beyond ureq, no C crypto, and no workspace crate.

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use serde_json::Value;
use sigillr_archtest::repo_root;

/// The normal tree's crate count measured at FTR-004 T6, `sigillr-client` itself not counted.
/// Raising it is a design change.
const MAX_CRATES: usize = 54;

/// Crates the normal tree must not hold; any `sigillr-*` crate is refused as well.
const FORBIDDEN: [&str; 7] = [
    "tokio",
    "hyper",
    "reqwest",
    "openssl-sys",
    "ring",
    "aws-lc-sys",
    "tonic",
];

/// Whether `parent` (a package and its resolved node) really turns on its normal dependency
/// `dep`. `cargo metadata` also lists an optional dependency that only a weak feature
/// (`dep?/feature`) names, which is not built (rustls-webpki's `ring`, ureq's `cookie_store`);
/// such an edge counts only when an enabled feature names `dep:<dep>` or `<dep>/<feature>`.
fn activates(parent: &Value, node: &Value, dep: &str) -> bool {
    let entries: Vec<&Value> = parent["dependencies"]
        .as_array()
        .expect("dependencies")
        .iter()
        .filter(|d| d["kind"].is_null())
        .filter(|d| d["name"] == dep || d["rename"] == dep)
        .collect();
    if entries.iter().any(|d| d["optional"] == false) {
        return true;
    }
    let keys: Vec<&str> = entries
        .iter()
        .map(|d| d["rename"].as_str().or(d["name"].as_str()).expect("name"))
        .collect();
    let defs = &parent["features"];
    node["features"]
        .as_array()
        .expect("features")
        .iter()
        .filter_map(|f| defs[f.as_str().expect("feature")].as_array())
        .flatten()
        .filter_map(Value::as_str)
        .any(|v| {
            keys.iter()
                .any(|k| v == format!("dep:{k}") || v.starts_with(&format!("{k}/")))
        })
}

/// The names of the crates reachable from `sigillr-client` by normal dependencies (any target),
/// one per package (two versions of a crate count twice). Features are as `cargo metadata`
/// resolves them for the whole workspace.
fn normal_tree() -> Vec<String> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--format-version", "1", "--locked"])
        .current_dir(repo_root())
        .output()
        .expect("cannot run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let meta: Value = serde_json::from_slice(&out.stdout).expect("cargo metadata JSON");
    let packages: BTreeMap<&str, &Value> = meta["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|p| (p["id"].as_str().expect("id"), p))
        .collect();
    let names: BTreeMap<&str, &str> = packages
        .iter()
        .map(|(id, p)| (*id, p["name"].as_str().expect("name")))
        .collect();
    let nodes: BTreeMap<&str, &Value> = meta["resolve"]["nodes"]
        .as_array()
        .expect("resolve.nodes")
        .iter()
        .map(|n| (n["id"].as_str().expect("id"), n))
        .collect();
    let root = names
        .iter()
        .find(|(_, n)| **n == "sigillr-client")
        .map(|(id, _)| *id)
        .expect("sigillr-client is a workspace member");

    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        for dep in nodes[id]["deps"].as_array().expect("deps") {
            let normal = dep["dep_kinds"]
                .as_array()
                .expect("dep_kinds")
                .iter()
                .any(|k| k["kind"].is_null());
            let pkg = dep["pkg"].as_str().expect("pkg");
            if normal && activates(packages[id], nodes[id], names[pkg]) && seen.insert(pkg) {
                stack.push(pkg);
            }
        }
    }
    seen.into_iter().map(|id| names[id].to_owned()).collect()
}

#[test]
fn client_dependency_tree_stays_small() {
    let tree = normal_tree();
    for name in &tree {
        assert!(
            !FORBIDDEN.contains(&name.as_str()),
            "sigillr-client's normal tree holds `{name}`"
        );
        assert!(
            !name.starts_with("sigillr"),
            "sigillr-client depends on the workspace crate `{name}`"
        );
    }
    assert!(
        tree.len() <= MAX_CRATES,
        "sigillr-client's normal tree has {} crates, above the {MAX_CRATES} measured at FTR-004 T6: {tree:?}",
        tree.len()
    );
}

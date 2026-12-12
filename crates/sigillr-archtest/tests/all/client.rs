//! `sigillr-client` keeps a small normal dependency tree (FTR-004): no async runtime, no HTTP
//! stack beyond ureq, no C crypto, and no workspace crate.

use std::collections::BTreeSet;
use std::process::Command;

use sigillr_archtest::cargo_root;

/// The normal tree's crate count measured at FTR-004 T6, `sigillr-client` itself not counted.
/// Raising it is a design change.
const MAX_CRATES: usize = 54;

/// The normal tree's crate count with the `delegation` feature on, measured at FTR-028 T1
/// (2026-12-03: 95), `sigillr-client` itself not counted. Raising it is a design change.
const MAX_CRATES_DELEGATION: usize = 95;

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

/// The names of the crates reachable from `sigillr-client` by normal dependencies (any target),
/// one per package (two versions of a crate count twice), `sigillr-client` itself not included.
///
/// This is the client's own tree, as `cargo tree -p sigillr-client -e normal` builds it. The
/// workspace-wide resolve of `cargo metadata` is not used: it unifies features with crates the
/// client does not depend on (MNT-004's tokio-postgres turned on features of crates the client
/// shares), so its count grew while the client's tree did not.
fn normal_tree(features: &[&str]) -> Vec<String> {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["tree", "--locked"])
        .args(features)
        .args([
            "-p",
            "sigillr-client",
            "-e",
            "normal",
            "--target",
            "all",
            "--prefix",
            "none",
            "--no-dedupe",
        ])
        .current_dir(cargo_root())
        .output()
        .expect("cannot run cargo tree");
    assert!(
        out.status.success(),
        "cargo tree failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let packages: BTreeSet<(String, String)> = text
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            Some((f.next()?.to_owned(), f.next()?.to_owned()))
        })
        .filter(|(name, _)| name != "sigillr-client")
        .collect();
    packages.into_iter().map(|(name, _)| name).collect()
}

/// Fails on a forbidden crate or a workspace crate in `tree`.
fn assert_no_forbidden(tree: &[String]) {
    for name in tree {
        assert!(
            !FORBIDDEN.contains(&name.as_str()),
            "sigillr-client's normal tree holds `{name}`"
        );
        assert!(
            !name.starts_with("sigillr"),
            "sigillr-client depends on the workspace crate `{name}`"
        );
    }
}

#[test]
fn client_dependency_tree_stays_small() {
    let tree = normal_tree(&[]);
    assert_no_forbidden(&tree);
    assert!(
        tree.len() <= MAX_CRATES,
        "sigillr-client's normal tree has {} crates, above the {MAX_CRATES} measured at FTR-004 T6: {tree:?}",
        tree.len()
    );
}

/// The tree with the optional `delegation` feature (FTR-028): the same forbidden list, and its
/// own limit. The default tree is checked unchanged above.
#[test]
fn client_delegation_tree_stays_small() {
    let tree = normal_tree(&["--features", "delegation"]);
    assert_no_forbidden(&tree);
    assert!(
        tree.len() <= MAX_CRATES_DELEGATION,
        "sigillr-client's normal tree with `delegation` has {} crates, above the {MAX_CRATES_DELEGATION} measured at FTR-028 T1: {tree:?}",
        tree.len()
    );
}

/// FTR-036 R-16: the `trusted-time` feature leaves the default tree unchanged: its dependencies
/// are optional and named only by that feature, no default feature turns it on, and the default
/// tree holds neither `x509-tsp` nor `cms`.
#[test]
fn client_default_features_unchanged() {
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .current_dir(cargo_root())
        .output()
        .expect("cannot run cargo metadata");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("metadata JSON");
    let client = v["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .find(|p| p["name"] == "sigillr-client")
        .expect("sigillr-client is a workspace member");
    let features = client["features"].as_object().expect("features");
    let default: Vec<&str> = features
        .get("default")
        .and_then(|d| d.as_array())
        .map(|d| d.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    assert!(
        !default.contains(&"trusted-time"),
        "the default features turn on trusted-time: {default:?}"
    );
    let tt: Vec<&str> = features["trusted-time"]
        .as_array()
        .expect("the trusted-time feature")
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for dep in [
        "x509-tsp",
        "cms",
        "rustls-webpki",
        "x509-cert",
        "der",
        "sha2",
    ] {
        let d = client["dependencies"]
            .as_array()
            .expect("dependencies")
            .iter()
            .find(|d| d["name"] == dep && d["kind"].is_null())
            .unwrap_or_else(|| panic!("sigillr-client depends on {dep}"));
        assert_eq!(d["optional"], true, "{dep} is optional");
        assert!(
            tt.contains(&format!("dep:{dep}").as_str()),
            "trusted-time names {dep}"
        );
        for (name, list) in features {
            if name != "trusted-time" {
                assert!(
                    !list
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|x| x == &format!("dep:{dep}")),
                    "the feature {name} also turns on {dep}"
                );
            }
        }
    }
    let tree = normal_tree(&[]);
    for name in ["x509-tsp", "cms", "cmpv2", "crmf"] {
        assert!(
            !tree.iter().any(|t| t == name),
            "the default tree holds {name}"
        );
    }
}

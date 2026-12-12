//! The supply-chain gate: deny.toml and supply-chain.yml (FEAT-006, baseline B-023 to B-026).

use sigillr_archtest::{cargo_root, read, repo_root, tool_lock_packages, under_tool_root};
use std::process::Command;

fn compact(text: &str) -> String {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// R-5. deny.toml has the four sections with the agreed settings; supply-chain.yml has the
/// triggers and the job.
#[test]
fn deny_config_covers_advisories_licences_and_sources() {
    let deny = compact(&read("deny.toml"));
    for needle in [
        "[advisories]",
        "yanked = \"deny\"",
        "ignore = []",
        "[licenses]",
        "confidence-threshold = 0.9",
        "[bans]",
        "multiple-versions = \"warn\"",
        "[sources]",
        "unknown-registry = \"deny\"",
        "unknown-git = \"deny\"",
    ] {
        assert!(deny.contains(needle), "deny.toml lacks `{needle}`");
    }
    for l in [
        "MIT",
        "Apache-2.0",
        "Apache-2.0 WITH LLVM-exception",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "Unicode-3.0",
        "Zlib",
    ] {
        assert!(
            deny.contains(&format!("\"{l}\"")),
            "deny.toml allow list lacks {l}"
        );
    }

    let wf = compact(&read(".github/workflows/supply-chain.yml"));
    for needle in [
        "push:",
        "pull_request:",
        "schedule:",
        "- cron: \"41 3 * * *\"",
        "workflow_dispatch:",
        "tags: [\"v*\"]",
        "- deny.toml",
        "- Cargo.lock",
        "supply-chain:",
        "EmbarkStudios/cargo-deny-action@",
    ] {
        assert!(wf.contains(needle), "supply-chain.yml lacks `{needle}`");
    }
}

/// R-5. `cargo deny --locked check advisories licenses bans sources` exits 0. It fetches the
/// advisory database, so it fails offline.
#[test]
fn cargo_deny_check_passes() {
    // Inside a larger workspace cargo runs from that workspace's root; the other tools' members
    // are left out, so only the tool's own crates and their dependencies are checked.
    let mut excluded = vec![];
    if cargo_root() != repo_root() {
        let meta = Command::new("cargo")
            .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
            .current_dir(cargo_root())
            .output()
            .expect("cannot run cargo metadata");
        assert!(
            meta.status.success(),
            "cargo metadata failed:\n{}",
            String::from_utf8_lossy(&meta.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&meta.stdout).expect("metadata JSON");
        for p in v["packages"].as_array().expect("packages") {
            let manifest = p["manifest_path"].as_str().expect("manifest_path");
            if !under_tool_root(std::path::Path::new(manifest)) {
                excluded.push("--exclude".to_owned());
                excluded.push(p["name"].as_str().expect("name").to_owned());
            }
        }
    }
    let config = repo_root().join("deny.toml");
    let out = Command::new("cargo")
        .args(["deny", "--locked"])
        .args(&excluded)
        .args(["check", "--config"])
        .arg(&config)
        .args(["advisories", "licenses", "bans", "sources"])
        .current_dir(cargo_root())
        .output()
        .expect("cannot run `cargo deny`: install cargo-deny (cargo install cargo-deny --locked)");
    assert!(
        out.status.success(),
        "cargo deny failed (offline? the advisory database is fetched):\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// DEF-015 R-1. Every `curve25519-dalek` in `Cargo.lock` is 5.1.0 or later: RUSTSEC-2026-0620
/// names 4.1.3, and the fix is in 5.1.0.
#[test]
fn lock_holds_no_curve25519_dalek_below_5_1() {
    // Inside a larger workspace, the entries reachable from the tool's own crates.
    for p in tool_lock_packages() {
        if p["name"].as_str() != Some("curve25519-dalek") {
            continue;
        }
        let version = p["version"].as_str().expect("a version");
        let release = version.split(['-', '+']).next().unwrap_or(version);
        let parts: Vec<u64> = release
            .split('.')
            .map(|n| n.parse().expect("a numeric version"))
            .collect();
        // A pre-release of 5.1.0 itself comes before 5.1.0.
        let pre = version[release.len()..].starts_with('-');
        let floor = [5, 1, 0].as_slice();
        assert!(
            parts.as_slice() > floor || (parts.as_slice() == floor && !pre),
            "Cargo.lock holds curve25519-dalek {version}, below 5.1.0 (RUSTSEC-2026-0620)"
        );
    }
}

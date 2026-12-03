//! The verifier guide and the conformance vectors' second implementation (FTR-017): the page
//! "Write a verifier in any language" documents the two calls and every rule, and the Python
//! reference runner agrees with every vector.

use std::process::Command;

use sigillr_archtest::{read, repo_root};

/// R-4: an independent implementation in another language passes every vector, so the vectors
/// are not merely what the Rust client agrees with. Skips when `python3` is not installed.
#[test]
fn python_reference_runner_passes_the_vectors() {
    let root = repo_root();
    let out = match sigillr_testkit::tool::run_tool(
        Command::new("python3")
            .arg("-I")
            .arg(root.join("conformance/runner/run.py"))
            .arg(root.join("conformance/lookup/v1")),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    ) {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("skipped: python3 is not installed");
            return;
        }
        Err(e) => panic!("run python3: {e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "the Python reference runner failed:\n{stdout}{stderr}"
    );
    assert!(stdout.contains(", 0 failures"), "{stdout}");
    // The runner is the standard library only, and small enough to read as a worked example.
    let src = read("conformance/runner/run.py");
    assert!(src.lines().count() <= 200, "run.py is over 200 lines");
    for line in src
        .lines()
        .filter(|l| l.starts_with("import ") || l.starts_with("from "))
    {
        let module = line.split_whitespace().nth(1).unwrap_or_default();
        assert!(
            ["json", "os", "re", "sys", "datetime"].contains(&module),
            "run.py imports {module}, which is not in the standard library list"
        );
    }
}

/// R-1: the guide page exists, is in `SUMMARY.md`, has a heading for each rule R1 to R9, and
/// names every property of the `KeyLookup` and `IdentityLookup` schemas of the verifier contract.
#[test]
fn verifier_guide_page_documents_calls_and_rules() {
    let page = read("docs/guide/write-a-verifier.md");
    assert!(
        read("docs/guide/SUMMARY.md").contains("(write-a-verifier.md)"),
        "the page is not in SUMMARY.md"
    );
    for call in ["GET /v1/keys/{fingerprint}", "GET /v1/identities/{user_id}"] {
        assert!(page.contains(call), "the page does not show {call}");
    }
    let headings: Vec<&str> = page
        .lines()
        .filter_map(|l| l.strip_prefix("### "))
        .collect();
    for n in 1..=9 {
        assert!(
            headings.iter().any(|h| h.starts_with(&format!("R{n} "))),
            "no heading for rule R{n}"
        );
    }
    let contract: serde_json::Value =
        serde_json::from_str(&read("crates/sigillr-api/openapi-verifier.json"))
            .expect("openapi-verifier.json is JSON");
    for schema in ["KeyLookup", "IdentityLookup"] {
        let props = contract["components"]["schemas"][schema]["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("the contract has no {schema} properties"));
        assert!(!props.is_empty(), "{schema} has no properties");
        for name in props.keys() {
            assert!(
                page.contains(&format!("`{name}`")),
                "the page does not name {schema}.{name}"
            );
        }
    }
}

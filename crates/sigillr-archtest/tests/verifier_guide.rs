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
    let out = match Command::new("python3")
        .arg("-I")
        .arg(root.join("conformance/runner/run.py"))
        .arg(root.join("conformance/lookup/v1"))
        .output()
    {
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

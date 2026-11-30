//! Make targets clean up after themselves (DEF-030 R-5).

use sigillr_archtest::read;

/// The text of one Makefile target's recipe: the lines after `name:` up to the next blank line.
fn recipe(makefile: &str, name: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in makefile.lines() {
        if inside {
            if line.trim().is_empty() {
                break;
            }
            out.push_str(line);
            out.push('\n');
        } else if line.starts_with(&format!("{name}:")) {
            inside = true;
        }
    }
    assert!(inside, "the Makefile has no `{name}` target");
    out
}

#[test]
fn screenshots_target_stops_its_grid() {
    let script = read("tools/screenshots/capture.sh");
    assert!(
        script.contains("trap cleanup EXIT") || script.contains("; cleanup' EXIT"),
        "capture.sh must run its teardown from an EXIT trap"
    );
    let start = script.find("cleanup() {").expect("a cleanup function");
    let body = &script[start
        ..script[start..]
            .find("\n}\n")
            .map_or(script.len(), |i| start + i)];
    assert!(
        body.contains("SHOTS_KEEP"),
        "the teardown must honour SHOTS_KEEP"
    );
    assert!(
        body.contains("docker rm -f \"$CONTAINER\""),
        "the teardown must remove the grid container"
    );
    assert!(
        body.contains("quickstart --down"),
        "the teardown must stop the quickstart it started"
    );
    assert!(
        script.contains("STARTED_GRID=1"),
        "the teardown stops the grid only when this run started it"
    );
    // The target still goes through capture.sh, so the trap covers it.
    let make = read("Makefile");
    assert!(recipe(&make, "screenshots").contains("tools/screenshots/capture.sh"));
    assert!(read("tools/screenshots/README.md").contains("SHOTS_KEEP=1"));
}

#[test]
fn kind_test_leaves_no_untracked_file() {
    let make = read("Makefile");
    let down = recipe(&make, "kind-down");
    for file in [
        "deploy/tofu/envs/kind/terraform.tfstate",
        "deploy/tofu/envs/kind/terraform.tfstate.backup",
        "deploy/tofu/envs/kind/.terraform.lock.hcl",
    ] {
        assert!(down.contains(file), "kind-down must remove {file}");
    }
    let test = recipe(&make, "kind-test");
    assert!(
        test.contains("kind-down"),
        "kind-test must run kind-down on exit"
    );
    assert!(
        test.contains("exit $$rc"),
        "kind-test must keep its own exit status after kind-down"
    );
}

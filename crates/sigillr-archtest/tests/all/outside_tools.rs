//! Outside tools in tests have a timeout (DEF-030 R-4): a test that runs a program other than the
//! crate's own binaries or cargo runs it through `sigillr_testkit::tool::run_tool` (or
//! `run_tool_input`), which kills it and fails naming the tool after its timeout (120 s by
//! default), so a hung `ssh-keygen` fails the run instead of stopping it.
//!
//! Scope: the test code of every crate that has `sigillr-testkit` as a dependency (its `tests/`
//! and the `#[cfg(test)]` part of its `src/`), and the testkit's own sources. That includes the
//! architecture tests and sigillr-audit. A file whose `Command::new(` is only text inside a
//! string is exempt by name in `FIXTURE_TEXT`, with its reason.

use sigillr_archtest::repo_root;
use std::path::{Path, PathBuf};

/// The helper itself, where `Command::new` is the point.
const HELPER: &str = "crates/sigillr-testkit/src/tool.rs";

/// `Command::new` sites that build a command for their callers to run through `run_tool`, with
/// the reason: (repository path, the text after `Command::new(`, reason).
const BUILDERS: &[(&str, &str, &str)] = &[(
    "crates/sigillr/tests/all/support/sigstore.rs",
    "&stack.cosign)",
    "cosign() builds the pinned cosign command; sigstore_local.rs runs every one through run_tool",
)];

/// Files where `Command::new(` is text, not a program start: (repository path, reason).
const FIXTURE_TEXT: &[(&str, &str)] = &[
    (
        "crates/sigillr-archtest/tests/all/outside_tools.rs",
        "the rule's own examples are text",
    ),
    (
        "crates/sigillr-archtest/tests/all/no_external_git.rs",
        "looks for the text Command::new(\"git\") in product code",
    ),
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The test code to check: (repository path with `/`, text).
fn test_code() -> Vec<(String, String)> {
    let root = repo_root();
    let mut code = vec![];
    let mut crates: Vec<PathBuf> = std::fs::read_dir(root.join("crates"))
        .expect("crates/")
        .map(|e| e.expect("dir entry").path())
        .collect();
    crates.sort();
    for dir in crates {
        let Ok(manifest) = std::fs::read_to_string(dir.join("Cargo.toml")) else {
            continue;
        };
        let testkit = dir.file_name().is_some_and(|n| n == "sigillr-testkit");
        if !testkit && !manifest.contains("sigillr-testkit") {
            continue;
        }
        let mut files = vec![];
        rust_files(&dir.join("tests"), &mut files);
        let mut src = vec![];
        rust_files(&dir.join("src"), &mut src);
        for file in files
            .into_iter()
            .map(|f| (f, true))
            .chain(src.into_iter().map(|f| (f, false)))
        {
            let (file, whole) = file;
            let text = std::fs::read_to_string(&file).expect("read source");
            let rel = file
                .strip_prefix(&root)
                .expect("under the repository")
                .to_string_lossy()
                .replace('\\', "/");
            let text = if whole || testkit {
                text
            } else {
                match text.find("#[cfg(test)]") {
                    Some(at) => text[at..].to_owned(),
                    None => continue,
                }
            };
            code.push((rel, text));
        }
    }
    code
}

/// The `Command::new` sites of `text` (the file at `path`) that do not run through `run_tool`,
/// as `path:line`.
fn untimed(path: &str, text: &str) -> Vec<String> {
    if path == HELPER || FIXTURE_TEXT.iter().any(|(p, _)| *p == path) {
        return vec![];
    }
    let mut found = vec![];
    for (at, _) in text.match_indices("Command::new(") {
        // rustfmt may break a long argument onto the next line
        let arg = text[at + "Command::new(".len()..].trim_start();
        let before = text[..at]
            .trim_end_matches("std::process::")
            .trim_end_matches("process::")
            .trim_end();
        // the crate's own binaries and cargo
        if arg.starts_with("env!(\"CARGO_BIN_EXE_")
            || arg.starts_with("sigillr_testkit::bin_exe(")
            || arg.starts_with("\"cargo\"")
            || arg.starts_with("std::env::var(\"CARGO\")")
        {
            continue;
        }
        // built and run in one expression: run_tool(Command::new(..).args(..), timeout)
        if before.ends_with("run_tool(") || before.ends_with("run_tool_input(") {
            continue;
        }
        // let mut c = Command::new(..); …; run_tool(&mut c, timeout)
        if let Some(name) = before
            .strip_suffix('=')
            .map(str::trim_end)
            .and_then(|b| b.rsplit_once("let mut "))
            .map(|(_, n)| n.trim())
            .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_alphanumeric() || c == '_'))
        {
            let after = &text[at..];
            if after.contains(&format!("run_tool(&mut {name},"))
                || after.contains(&format!("run_tool_input(&mut {name},"))
            {
                continue;
            }
        }
        if BUILDERS
            .iter()
            .any(|(p, a, _)| *p == path && arg.starts_with(a))
        {
            continue;
        }
        let line = text[..at].matches('\n').count() + 1;
        found.push(format!("{path}:{line}"));
    }
    found
}

/// R-4. Every outside program a test runs has a timeout: no `Command::new` in test code outside
/// the helper, the crate's own binaries and cargo, unless the command goes to `run_tool`.
#[test]
fn outside_tools_in_tests_have_a_timeout() {
    let code = test_code();
    assert!(code.len() > 50, "only {} files were checked", code.len());
    assert!(
        code.iter().any(|(p, _)| p == HELPER),
        "the helper {HELPER} exists"
    );
    let mut found = vec![];
    for (path, text) in &code {
        found.extend(untimed(path, text));
    }
    assert!(
        found.is_empty(),
        "outside tools run without sigillr_testkit::tool::run_tool (a hang would stop the run):\n{}",
        found.join("\n")
    );
    for (path, reason) in FIXTURE_TEXT {
        assert!(!reason.is_empty());
        let text = std::fs::read_to_string(repo_root().join(path)).expect(path);
        assert!(
            text.contains("Command::new("),
            "{path} no longer needs its exemption"
        );
    }
    for (path, arg, reason) in BUILDERS {
        assert!(!reason.is_empty());
        let text = &code.iter().find(|(p, _)| p == path).expect(path).1;
        assert!(
            text.contains(&format!("Command::new({arg}")),
            "{path} still builds Command::new({arg}"
        );
    }

    // the rule itself
    let p = "crates/x/tests/t.rs";
    let plain = "let out = Command::new(\"git\")\n    .arg(\"x\")\n    .output();\n";
    assert_eq!(untimed(p, plain), vec![format!("{p}:1")]);
    let std = "let ok = std::process::Command::new(\"ssh-keygen\").status();\n";
    assert_eq!(untimed(p, std).len(), 1);
    let wrapped =
        "let out = run_tool(\n    Command::new(\"git\").arg(\"x\"),\n    TOOL_TIMEOUT,\n);\n";
    assert!(untimed(p, wrapped).is_empty());
    let std_wrapped =
        "run_tool_input(std::process::Command::new(\"ssh-keygen\").arg(\"-Y\"), b\"\", T)";
    assert!(untimed(p, std_wrapped).is_empty());
    let named = "let mut c = Command::new(\"kubectl\");\nc.arg(\"x\");\nrun_tool(&mut c, T)\n";
    assert!(untimed(p, named).is_empty());
    let named_unrun = "let mut c = Command::new(\"kubectl\");\nc.arg(\"x\");\nc.output()\n";
    assert_eq!(untimed(p, named_unrun).len(), 1);
    let own = "Command::new(env!(\"CARGO_BIN_EXE_sigillr\")).output();\nCommand::new(\"cargo\").output();\n";
    assert!(untimed(p, own).is_empty());
    let own_split = "std::process::Command::new(\n    sigillr_testkit::bin_exe(\"sigillr\", env!(\"CARGO_BIN_EXE_sigillr\")),\n)\n.output();\n";
    assert!(untimed(p, own_split).is_empty());
    assert!(untimed(HELPER, plain).is_empty());
}

/// The `Command::new` sites of `text` (the file at `path`) that start one of the crate's own
/// binaries by the path fixed at compile time, as `path:line`.
fn compile_time_binary(path: &str, text: &str) -> Vec<String> {
    text.match_indices("Command::new(")
        .filter(|(at, _)| {
            text[at + "Command::new(".len()..]
                .trim_start()
                .starts_with("env!(\"CARGO_BIN_EXE_")
        })
        .map(|(at, _)| format!("{path}:{}", text[..at].matches('\n').count() + 1))
        .collect()
}

/// DEF-032 R-1. Tests start the crate's own binaries through `sigillr_testkit::bin_exe`, which
/// reads the path nextest gives at run time, so a test run from an archive in another job (CI's
/// integration job) finds the binary where the build's `target` folder does not exist.
#[test]
fn own_binary_found_at_run_time() {
    // the rule itself
    let p = "crates/x/tests/t.rs";
    let fixed = "let a = 1;\nCommand::new(env!(\"CARGO_BIN_EXE_sigillr\")).output();\n";
    assert_eq!(compile_time_binary(p, fixed), vec![format!("{p}:2")]);
    let fixed_split = "std::process::Command::new(\n    env!(\"CARGO_BIN_EXE_sigillr\"),\n)";
    assert_eq!(compile_time_binary(p, fixed_split).len(), 1);
    let run_time =
        "Command::new(sigillr_testkit::bin_exe(\"sigillr\", env!(\"CARGO_BIN_EXE_sigillr\")))";
    assert!(compile_time_binary(p, run_time).is_empty());
    let run_time_split = "Command::new(\n    sigillr_testkit::bin_exe(\"sigillr\", env!(\"CARGO_BIN_EXE_sigillr\")),\n)";
    assert!(compile_time_binary(p, run_time_split).is_empty());

    let code = test_code();
    assert!(code.len() > 50, "only {} files were checked", code.len());
    let mut found = vec![];
    for (path, text) in &code {
        found.extend(compile_time_binary(path, text));
    }
    assert!(
        found.is_empty(),
        "tests start an own binary by its compile-time path; use sigillr_testkit::bin_exe:\n{}",
        found.join("\n")
    );
}

/// DEF-029 R-3. The architecture tests and the audit tests are under the rule: both crates have
/// `sigillr-testkit` as a dependency, and the files that start `tofu` and `versitygw` are checked.
#[test]
fn outside_tools_rule_covers_archtest_and_audit() {
    for krate in ["sigillr-archtest", "sigillr-audit"] {
        let manifest =
            std::fs::read_to_string(repo_root().join(format!("crates/{krate}/Cargo.toml")))
                .expect("manifest");
        assert!(
            manifest.contains("sigillr-testkit"),
            "{krate} has no sigillr-testkit dependency, so the rule skips it"
        );
    }
    let code = test_code();
    for path in [
        "crates/sigillr-archtest/tests/all/image.rs",
        "crates/sigillr-audit/tests/all/support/versitygw.rs",
    ] {
        assert!(code.iter().any(|(p, _)| p == path), "{path} is not checked");
    }
}

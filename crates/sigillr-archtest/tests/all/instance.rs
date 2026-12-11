//! The public instance's host and operator are named in one tracked place outside the guide's
//! pages (MNT-017): `docs/guide/snippets/public-instance.txt`. The tests that need them read them
//! from it, and no other tracked source file outside `docs/`, `README.md` and `CLAUDE.md` may name
//! either.

#![allow(dead_code)]

use std::process::Command;

use sigillr_archtest::{read, repo_root};

const SNIPPET: &str = "docs/guide/snippets/public-instance.txt";

/// The host (the first token of letters, digits, dots and hyphens that holds a dot, trailing
/// punctuation removed) and the operator (the word after "run by ") of the snippet's sentence.
/// Panics with the file's name when either is missing.
pub fn public_instance() -> (String, String) {
    instance_of(&read(SNIPPET))
}

fn instance_of(text: &str) -> (String, String) {
    let host = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .map(|t| t.trim_matches(|c| c == '.' || c == '-'))
        .find(|t| t.contains('.'))
        .unwrap_or_else(|| panic!("{SNIPPET} names no host"));
    let op: String = text
        .split_once("run by ")
        .unwrap_or_else(|| panic!("{SNIPPET} names no operator after \"run by \""))
        .1
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '-')
        .collect();
    assert!(!op.is_empty(), "{SNIPPET} names no operator");
    (host.to_owned(), op)
}

/// The host without its first label: the domain the instance sits in.
pub fn registrable(host: &str) -> &str {
    host.split_once('.').map_or(host, |(_, rest)| rest)
}

/// The lines of `text` that hold `needles` (already lowercase), as `line number`.
fn hits(text: &str, needles: &[&str]) -> Vec<usize> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| {
            let l = l.to_lowercase();
            needles.iter().any(|n| l.contains(n))
        })
        .map(|(i, _)| i + 1)
        .collect()
}

#[test]
fn the_snippet_names_a_host_and_an_operator() {
    let (host, op) = instance_of(
        "state: pending\nThe public instance, a.example.org, is run by acme and is being deployed.\n",
    );
    assert_eq!((host.as_str(), op.as_str()), ("a.example.org", "acme"));
    let (host, op) =
        instance_of("state: live\nThe public instance is run by acme at b.example.org.\n");
    assert_eq!((host.as_str(), op.as_str()), ("b.example.org", "acme"));
    assert_eq!(registrable("sigillr.example.org"), "example.org");
    assert_eq!(hits("x\nAn ACME here\n", &["acme"]), [2]);
}

/// MNT-017 R-1: no tracked source file outside `docs/`, `README.md` and `CLAUDE.md` names the
/// public instance's host or its operator.
#[test]
fn no_tracked_source_names_the_public_instance() {
    let (host, op) = public_instance();
    let needles = [host.to_lowercase(), op.to_lowercase()];
    let needles: Vec<&str> = needles.iter().map(String::as_str).collect();
    let root = repo_root();
    let out = sigillr_testkit::tool::run_tool(
        Command::new("git")
            .args(["ls-files", "-z"])
            .current_dir(&root),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .expect("git ls-files");
    assert!(out.status.success(), "git ls-files failed");
    let mut found = Vec::new();
    for name in out.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        if name.starts_with("docs/") || name == "README.md" || name == "CLAUDE.md" {
            continue;
        }
        let Ok(bytes) = std::fs::read(root.join(name)) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        for line in hits(&text, &needles) {
            found.push(format!("{name}:{line}"));
        }
    }
    assert!(
        found.is_empty(),
        "tracked files name the public instance's host or operator: {found:#?}"
    );
}

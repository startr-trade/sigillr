//! DOC-010 R-1: the guide names every `SIGILLR_*` setting the shipped crates read (on the
//! configuration page) and every audit event kind they emit (on the auditing page).
//!
//! Source is read without test code: files named `tests.rs`, `*_tests.rs`, `test_support.rs` and
//! `tests/` folders are skipped, and each file stops at its first `#[cfg(test)]`. Event kinds are
//! the string literals of a known family (`key.…`, `org.…`) that are not inside a `tracing::` macro
//! call (or a cap error's `field:`, or the model's caps module), which is how log-only names such as `oidc.key_bootstrap` are told from audit events.

use std::collections::BTreeSet;
use std::path::Path;

use sigillr_archtest::{read, repo_root};

const CONFIGURATION: &str = "docs/guide/configuration.md";
const AUDITING: &str = "docs/guide/auditing.md";

/// Settings the shipped code names but an operator never sets, each with its reason.
const SETTINGS_EXEMPT: &[(&str, &str)] = &[(
    "SIGILLR_INDEX_SCHEMA_HASH",
    "a build-time variable read with env!, set by the build script",
)];

const FAMILIES: &[&str] = &[
    "key",
    "identity",
    "org",
    "oidc",
    "authorisation",
    "logout",
    "recovery",
    "passkey",
    "profile",
    "moderation",
    "nip05",
    "registry",
    "second_factor",
    "2fa",
];

const FILE_EXTENSIONS: &[&str] = &[
    "pem", "crt", "key", "html", "js", "css", "txt", "git", "rs", "cnf", "csr", "lock",
];

fn source_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "tests" {
                source_files(&path, out);
            }
        } else if name.ends_with(".rs")
            && name != "tests.rs"
            && name != "test_support.rs"
            && !name.ends_with("_tests.rs")
        {
            out.push(path);
        }
    }
}

/// Files whose family literals are names of capacity checks (the `field` of a cap error), not audit
/// events: the model's caps module names `identity.tags`, `key.subkeys` and the like, each with
/// its limit, and emits no audit event.
const EVENT_FREE_FILES: &[&str] = &["sigillr-model/src/caps.rs"];

/// The shipped (non-test) code of every crate but the architecture and test-kit crates.
fn shipped_sources() -> Vec<String> {
    let crates = repo_root().join("crates");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("crates dir") {
        let path = entry.expect("entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "sigillr-archtest" || name == "sigillr-testkit" {
            continue;
        }
        let src = path.join("src");
        if src.is_dir() {
            source_files(&src, &mut files);
        }
    }
    files
        .iter()
        .filter(|f| {
            let p = f.to_string_lossy().replace('\\', "/");
            !EVENT_FREE_FILES.iter().any(|e| p.ends_with(e))
        })
        .map(|f| {
            let text = std::fs::read_to_string(f).expect("read source");
            match text.find("#[cfg(test)]") {
                Some(i) => text[..i].to_owned(),
                None => text,
            }
        })
        .collect()
}

/// Names `SIGILLR_[A-Z0-9_]+` in `text`, without the test-only `SIGILLR_TEST_` family.
fn setting_names(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(p) = text[i..].find("SIGILLR_") {
        let start = i + p;
        let mut end = start + "SIGILLR_".len();
        while end < bytes.len()
            && (bytes[end].is_ascii_uppercase()
                || bytes[end].is_ascii_digit()
                || bytes[end] == b'_')
        {
            end += 1;
        }
        // A trailing underscore is a prefix (`SIGILLR_AUDIT_*`), not a setting.
        let name = &text[start..end];
        let is_prefix = name.ends_with('_');
        let preceded =
            start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !preceded
            && !is_prefix
            && name.len() > "SIGILLR_".len()
            && !name.starts_with("SIGILLR_TEST_")
        {
            out.insert(name.to_owned());
        }
        i = end;
    }
    out
}

fn is_event_literal(s: &str) -> bool {
    let mut parts = s.split('.');
    let first = parts.next().unwrap_or("");
    if !FAMILIES.contains(&first) {
        return false;
    }
    let rest: Vec<&str> = parts.collect();
    !rest.is_empty()
        && rest
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
        && !FILE_EXTENSIONS.contains(rest.last().unwrap())
}

/// Event kinds: family literals outside comments and `tracing::` macro calls.
fn event_kinds(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_tracing = false;
    for line in text.lines() {
        let t = line.trim_start();
        // `field: "identity.ops"` names a capacity check in a cap error, not an audit event.
        if t.starts_with("//") || t.starts_with("field:") {
            continue;
        }
        if t.contains("tracing::") {
            in_tracing = true;
        }
        if !in_tracing {
            let mut parts = line.split('"');
            parts.next();
            for (n, lit) in parts.enumerate() {
                if n % 2 == 0 && is_event_literal(lit) {
                    out.insert(lit.to_owned());
                }
            }
        }
        if in_tracing && t.trim_end().ends_with(");") {
            in_tracing = false;
        }
    }
    out
}

fn mentions(doc: &str, name: &str, quoted: bool) -> bool {
    if quoted {
        return doc.contains(&format!("`{name}`"));
    }
    let mut from = 0;
    while let Some(p) = doc[from..].find(name) {
        let end = from + p + name.len();
        let next = doc.as_bytes().get(end).copied().unwrap_or(b' ');
        if !(next.is_ascii_uppercase() || next.is_ascii_digit() || next == b'_') {
            return true;
        }
        from = end;
    }
    false
}

#[test]
fn guide_names_every_setting_and_audit_event() {
    let sources = shipped_sources();
    let config = read(CONFIGURATION);
    let auditing = read(AUDITING);
    let mut missing = Vec::new();

    let mut settings = BTreeSet::new();
    let mut events = BTreeSet::new();
    for s in &sources {
        settings.extend(setting_names(s));
        events.extend(event_kinds(s));
    }
    assert!(
        settings.len() > 100,
        "found only {} settings",
        settings.len()
    );
    assert!(events.len() > 40, "found only {} event kinds", events.len());

    for name in &settings {
        if SETTINGS_EXEMPT.iter().any(|(n, _)| n == name) {
            continue;
        }
        if !mentions(&config, name, false) {
            missing.push(format!("setting {name} is not on {CONFIGURATION}"));
        }
    }
    for name in &events {
        if !mentions(&auditing, name, true) {
            missing.push(format!("audit event `{name}` is not on {AUDITING}"));
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

#[test]
fn settings_exemptions_are_still_needed() {
    let mut settings = BTreeSet::new();
    for s in shipped_sources() {
        settings.extend(setting_names(&s));
    }
    let config = read(CONFIGURATION);
    for (name, reason) in SETTINGS_EXEMPT {
        assert!(!reason.is_empty());
        assert!(
            settings.contains(*name),
            "{name} is no longer read: drop its exemption"
        );
        assert!(
            !mentions(&config, name, false),
            "{name} is documented: drop its exemption"
        );
    }
}

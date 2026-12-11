//! Every image a deployment file under `deploy/` names carries its registry (DEF-063), so a
//! container runtime that refuses short names, as CRI-O does in its short-name enforcing mode,
//! still starts it.

use std::process::Command;

use sigillr_archtest::repo_root;

const EXTENSIONS: [&str; 5] = ["yaml", "yml", "tf", "hcl", "tftpl"];

/// Whether `image` begins with a registry host: the part before its first `/` holds a `.` or a
/// `:`, or is `localhost`.
fn qualified(image: &str) -> bool {
    image
        .split_once('/')
        .is_some_and(|(host, _)| host.contains('.') || host.contains(':') || host == "localhost")
}

/// The image value of one line, quotes removed: YAML `image:` or `- image:`, or HCL
/// `image = "…"`. A value that starts with `${` is a variable and is left to its own test.
fn image_value(line: &str) -> Option<String> {
    let t = line.trim();
    let t = t.strip_prefix("- ").unwrap_or(t);
    let rest = if let Some(r) = t.strip_prefix("image:") {
        r
    } else {
        t.strip_prefix("image")
            .map(str::trim_start)
            .and_then(|r| r.strip_prefix('='))?
    };
    let v = rest.trim();
    let v = v.split(" #").next().unwrap_or(v).trim();
    let v = v.trim_matches(|c| c == '"' || c == '\'');
    (!v.is_empty() && !v.starts_with("${") && !placeholder(v)).then(|| v.to_owned())
}

/// Whether `image`'s name (before any `@` or `:`) is a placeholder in capitals that a script
/// replaces before applying, such as `BENCH_IMAGE`.
fn placeholder(image: &str) -> bool {
    let name = image.split(['@', ':']).next().unwrap_or(image);
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Each image reference in the deployment files git tracks under `deploy/`, as
/// `(file, line number, value)`.
fn deploy_image_refs() -> Vec<(String, usize, String)> {
    let root = repo_root();
    let out = sigillr_testkit::tool::run_tool(
        Command::new("git")
            .args(["ls-files", "-z", "deploy"])
            .current_dir(&root),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .expect("git ls-files");
    assert!(out.status.success(), "git ls-files failed");
    let mut refs = Vec::new();
    for name in out.stdout.split(|b| *b == 0).filter(|n| !n.is_empty()) {
        let name = String::from_utf8_lossy(name).into_owned();
        let ext = name.rsplit('.').next().unwrap_or("");
        if !EXTENSIONS.contains(&ext) {
            continue;
        }
        let text = std::fs::read_to_string(root.join(&name))
            .unwrap_or_else(|e| panic!("cannot read {name}: {e}"));
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            if let Some(v) = image_value(line) {
                refs.push((name.clone(), i + 1, v));
            }
        }
    }
    refs
}

/// DEF-063 R-1: every image reference under `deploy/` begins with a registry host.
#[test]
fn deploy_images_name_their_registry() {
    let refs = deploy_image_refs();
    assert!(
        refs.iter().any(|(_, _, v)| v.contains("openbao")),
        "no image reference found under deploy/: the scan is broken"
    );
    let short: Vec<String> = refs
        .iter()
        .filter(|(_, _, v)| !qualified(v))
        .map(|(f, l, v)| format!("{f}:{l} {v}"))
        .collect();
    assert!(
        short.is_empty(),
        "images under deploy/ without a registry host: {short:#?}"
    );
}

#[test]
fn qualified_tells_registry_hosts_from_short_names() {
    assert!(!qualified("postgres:17"));
    assert!(!qualified("openbao/openbao:2"));
    assert!(qualified("docker.io/library/postgres:17"));
    assert!(qualified("ghcr.io/a/b"));
    assert!(qualified("localhost:5000/x"));
    assert_eq!(
        image_value("          image: postgres:17@sha256:ab"),
        Some("postgres:17@sha256:ab".to_owned())
    );
    assert_eq!(
        image_value("  - image: \"docker.io/x/y:1\""),
        Some("docker.io/x/y:1".to_owned())
    );
    assert_eq!(
        image_value("      image     = \"ghcr.io/o/p:v1\""),
        Some("ghcr.io/o/p:v1".to_owned())
    );
    assert_eq!(image_value("    image: ${QS_IMAGE:-x}"), None);
    assert_eq!(
        image_value("    image: BENCH_IMAGE@sha256:BENCH_DIGEST"),
        None
    );
    assert_eq!(image_value("  imagePullPolicy: IfNotPresent"), None);
}

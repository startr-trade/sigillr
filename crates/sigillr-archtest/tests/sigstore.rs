//! The local Sigstore test's scripts and workflow (FEAT-025): every download under
//! `scripts/sigstore/` is checked against a sha256 pinned in `versions.env`, and `versions.env`
//! has no empty value.

use std::fs;

use sigillr_archtest::repo_root;

/// How many lines after a download its sha256 check may come.
const CHECK_WITHIN: usize = 10;

/// The keys `versions.env` pins.
const PINNED: &[&str] = &[
    "SCAFFOLDING_VERSION",
    "SCAFFOLDING_SHA256",
    "COSIGN_VERSION",
    "COSIGN_SHA256",
    "KIND_NODE_IMAGE",
];

/// The `(line number, line)` of each download in `src` that no sha256 check against a
/// `versions.env` value (`sha256sum` and a `*_SHA256` variable) follows within
/// [`CHECK_WITHIN`] lines.
fn unchecked_downloads(src: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let code = |l: &str| !l.trim_start().starts_with('#');
    let downloads = |l: &str| {
        code(l)
            && l.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .any(|w| w == "curl" || w == "wget")
    };
    lines
        .iter()
        .enumerate()
        .filter(|(_, l)| downloads(l))
        .filter(|(i, _)| {
            !lines
                .iter()
                .skip(i + 1)
                .take(CHECK_WITHIN)
                .any(|l| code(l) && l.contains("sha256sum") && l.contains("_SHA256"))
        })
        .map(|(i, l)| (i + 1, l.trim().to_string()))
        .collect()
}

/// The keys of `versions.env` text, with their values (quotes dropped).
fn pins(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            let v = v.split(" #").next().unwrap_or("").trim().trim_matches('"');
            (k.trim().to_string(), v.to_string())
        })
        .collect()
}

#[test]
fn sigstore_scripts_pin_their_downloads() {
    let dir = repo_root().join("scripts/sigstore");
    let mut scripts: Vec<_> = fs::read_dir(&dir)
        .expect("scripts/sigstore")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "sh"))
        .collect();
    scripts.sort();
    assert!(!scripts.is_empty(), "no scripts under scripts/sigstore");
    let mut bad = Vec::new();
    for path in &scripts {
        let src = fs::read_to_string(path).expect("script");
        for (n, line) in unchecked_downloads(&src) {
            bad.push(format!("{}:{n}: {line}", path.display()));
        }
    }
    assert!(
        bad.is_empty(),
        "downloads with no sha256 check against versions.env within {CHECK_WITHIN} lines:\n{}",
        bad.join("\n")
    );

    let env = dir.join("versions.env");
    if let Ok(text) = fs::read_to_string(&env) {
        let pins = pins(&text);
        for key in PINNED {
            match pins.iter().find(|(k, _)| k == key) {
                Some((_, v)) => assert!(!v.is_empty(), "versions.env: {key} is empty"),
                None => panic!("versions.env does not pin {key}"),
            }
        }
        let image = &pins.iter().find(|(k, _)| k == "KIND_NODE_IMAGE").unwrap().1;
        assert!(
            image.contains("@sha256:"),
            "versions.env: KIND_NODE_IMAGE is not pinned by digest: {image}"
        );
    }
}

#[test]
fn unchecked_downloads_are_found() {
    let ok = "curl -fsSL -o f \"$url\"\necho \"$COSIGN_SHA256  f\" | sha256sum -c -\n";
    assert!(unchecked_downloads(ok).is_empty());
    let bad = "curl -fsSL -o f \"$url\"\nchmod +x f\n";
    assert_eq!(unchecked_downloads(bad).len(), 1);
    let comment = "# curl is used below\necho hi\n";
    assert!(unchecked_downloads(comment).is_empty());
}

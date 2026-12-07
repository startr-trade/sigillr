//! The local Sigstore test's scripts and workflow (FEAT-025): every download under
//! `scripts/sigstore/` is checked against a sha256 pinned in `versions.env`, and `versions.env`
//! pins every tool and manifest, none empty, the kind node image by digest.

use std::fs;

use sigillr_archtest::repo_root;

/// How many lines after a download its sha256 check may come.
const CHECK_WITHIN: usize = 10;

/// The keys `versions.env` pins.
const PINNED: &[&str] = &[
    "KIND_VERSION",
    "KIND_SHA256",
    "KIND_NODE_IMAGE",
    "KNATIVE_VERSION",
    "KNATIVE_SERVING_CRDS_SHA256",
    "KNATIVE_SERVING_CORE_SHA256",
    "KOURIER_SHA256",
    "SCAFFOLDING_VERSION",
    "SCAFFOLDING_FULCIO_SHA256",
    "SCAFFOLDING_CTLOG_SHA256",
    "SCAFFOLDING_REKOR_TILES_SHA256",
    "SCAFFOLDING_TSA_SHA256",
    "SCAFFOLDING_TUF_SHA256",
    "COSIGN_VERSION",
    "COSIGN_SHA256",
];

/// Whether `line` downloads a file: a `wget`, or a `curl` that writes its body to a file
/// (`-o`/`--output` other than `/dev/null`, or `-O`). A probe that discards the body
/// (`-o /dev/null`) or a mention of the tool's name is not a download.
fn downloads(line: &str) -> bool {
    if line.trim_start().starts_with('#') {
        return false;
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    fn tool<'a>(w: &&'a str) -> &'a str {
        w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '-')
    }
    if words.iter().any(|w| tool(w) == "wget") {
        return true;
    }
    let Some(at) = words.iter().position(|w| tool(w) == "curl") else {
        return false;
    };
    let rest = &words[at + 1..];
    rest.iter().enumerate().any(|(i, w)| match *w {
        "-O" | "--remote-name" => true,
        "-o" | "--output" => rest.get(i + 1).is_some_and(|f| *f != "/dev/null"),
        w if w.starts_with('-') && !w.starts_with("--") && w.ends_with('o') => {
            rest.get(i + 1).is_some_and(|f| *f != "/dev/null")
        }
        _ => false,
    })
}

/// The `(line number, line)` of each download in `src` ([`downloads`]) that no sha256 check
/// against a `versions.env` value (`sha256sum` and a `*_SHA256` variable) follows within
/// [`CHECK_WITHIN`] lines.
fn unchecked_downloads(src: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let code = |l: &str| !l.trim_start().starts_with('#');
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

    let text = fs::read_to_string(dir.join("versions.env")).expect("scripts/sigstore/versions.env");
    {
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
    let probe = "retry 30 1 curl -s -o /dev/null --max-time 2 \"$u\"\n";
    assert!(unchecked_downloads(probe).is_empty());
    let tools = "for tool in docker curl jq; do\n";
    assert!(unchecked_downloads(tools).is_empty());
    assert_eq!(unchecked_downloads("curl -fsSLo f \"$u\"\n").len(), 1);
    assert_eq!(unchecked_downloads("wget \"$u\"\n").len(), 1);
}

/// The lines of the workflow's top-level `on:` block.
fn triggers(text: &str) -> Vec<&str> {
    text.lines()
        .skip_while(|l| !l.starts_with("on:"))
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' ') || l.starts_with('#'))
        .collect()
}

#[test]
fn sigstore_workflow_is_not_a_pr_gate() {
    let path = repo_root().join(".github/workflows/sigstore.yml");
    let text = fs::read_to_string(&path).expect(".github/workflows/sigstore.yml");
    let on = triggers(&text);
    assert!(!on.is_empty(), "sigstore.yml has no `on:` block");
    let names: Vec<&str> = on
        .iter()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   "))
        .map(|l| l.trim().trim_end_matches(':'))
        .collect();
    for gate in ["pull_request", "pull_request_target", "push", "merge_group"] {
        assert!(
            !names.contains(&gate),
            "sigstore.yml must not run on {gate}: {names:?}"
        );
    }
    assert!(
        names.contains(&"schedule") && names.contains(&"workflow_dispatch"),
        "sigstore.yml runs nightly and on dispatch: {names:?}"
    );
    assert!(
        text.lines()
            .any(|l| l.trim_start().starts_with("timeout-minutes:")),
        "sigstore.yml's job needs a timeout"
    );
    for line in text
        .lines()
        .filter(|l| l.trim_start().starts_with("- uses:") || l.trim_start().starts_with("uses:"))
    {
        let target = line.split("uses:").nth(1).expect("uses").trim();
        let reference = target.split_whitespace().next().unwrap_or("");
        let sha = reference.rsplit_once('@').map(|(_, r)| r).unwrap_or("");
        assert!(
            sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit()),
            "sigstore.yml: action not pinned by a full SHA: {}",
            line.trim()
        );
    }
}

#[test]
fn triggers_are_read() {
    let wf = "name: x\non:\n  schedule:\n    - cron: \"1 2 * * *\"\n  push:\n\njobs:\n  a:\n";
    let on = triggers(wf);
    assert!(on.iter().any(|l| l.trim() == "push:"), "{on:?}");
    assert!(!on.iter().any(|l| l.contains("jobs")), "{on:?}");
}

/// A file under the repository root, as text.
fn text(rel: &str) -> String {
    fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// DEF-048 R-4: `make sigstore-sign` runs `scripts/sigstore/sign.sh`, which opens the chosen
/// browser through an `xdg-open` placed first on `PATH`, passes the desktop's variables through
/// `env -i`, calls back to a non-zero port, then verifies; `running.md` names the target.
#[test]
fn local_sigstore_sign_opens_the_chosen_browser() {
    let sign = text("scripts/sigstore/sign.sh");
    for needle in [
        "SIGSTORE_BROWSER",
        "shim/xdg-open",
        "PATH=\"$shim:",
        "DISPLAY=",
        "WAYLAND_DISPLAY=",
        "XDG_RUNTIME_DIR=",
        "DBUS_SESSION_BUS_ADDRESS=",
        "SIGSTORE_CALLBACK_PORT:-18999",
        "verify-blob",
    ] {
        assert!(sign.contains(needle), "sign.sh: {needle}");
    }
    assert!(!sign.contains("127.0.0.1:0/"), "sign.sh: port 0");
    let make = text("Makefile");
    assert!(
        make.contains("sigstore-sign:") && make.contains("scripts/sigstore/sign.sh"),
        "the Makefile target"
    );
    assert!(
        text("docs/guide/running.md").contains("make sigstore-sign"),
        "running.md names the target"
    );
}

/// DEF-048 R-6: `up.sh` loads the local Fulcio's chain into Sigillr's `SIGILLR_SIGSTORE_ROOTS`,
/// and `sign.sh` resolves the signing certificate it gets.
#[test]
fn sigstore_up_trusts_the_local_fulcio_root() {
    let up = text("scripts/sigstore/up.sh");
    assert!(
        up.contains("/api/v2/trustBundle"),
        "up.sh fetches Fulcio's chain"
    );
    assert!(
        up.contains("SIGILLR_SIGSTORE_ROOTS="),
        "up.sh sets the roots"
    );
    assert!(
        text("scripts/sigstore/sign.sh").contains("/v1/sigstore/resolve"),
        "sign.sh resolves"
    );
}

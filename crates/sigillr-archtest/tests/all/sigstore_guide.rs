//! The Sigstore operator guide (FEAT-043 R-2): its sample Fulcio entry is what an operator of the
//! public instance pastes, and the page links it.

use sigillr_archtest::read;

/// The `key: value` members of a block-style YAML mapping, with their indentation, comments and
/// blank lines left out. Refuses what this sample must not hold: tabs, flow collections, anchors,
/// a member without a colon.
fn members(yaml: &str) -> Result<Vec<(usize, String, String)>, String> {
    let mut out = Vec::new();
    for (n, line) in yaml.lines().enumerate() {
        let body = line.split(" #").next().unwrap_or("");
        if body.trim().is_empty() || body.trim_start().starts_with('#') {
            continue;
        }
        if line.contains('\t') || body.contains(['{', '[', '&', '*']) {
            return Err(format!("line {}: not plain block YAML: {line}", n + 1));
        }
        let indent = body.len() - body.trim_start().len();
        let (key, value) = body
            .trim()
            .split_once(':')
            .ok_or_else(|| format!("line {}: no `key:`: {line}", n + 1))?;
        out.push((indent, key.trim().to_owned(), value.trim().to_owned()));
    }
    Ok(out)
}

/// R-2 (supporting): the sample parses as one issuer entry under `oidc-issuers`, keyed by and
/// pointing at `https://sigillr.provr.dev`, for client `sigstore`, of type `username`, with the
/// issuer's host as `subject-domain`; and the guide links the sample.
#[test]
fn sigstore_guide_sample_config_parses() {
    let sample = read("docs/guide/examples/fulcio-config.yaml");
    let m = members(&sample).expect("the sample parses");
    let get = |indent: usize, key: &str| {
        m.iter()
            .find(|(i, k, _)| *i == indent && k == key)
            .map(|(_, _, v)| v.as_str())
    };
    assert_eq!(get(0, "oidc-issuers"), Some(""), "a top-level oidc-issuers");
    let entries: Vec<_> = m.iter().filter(|(i, _, _)| *i == 2).collect();
    assert_eq!(entries.len(), 1, "one issuer entry: {entries:?}");
    let origin = "https://sigillr.provr.dev";
    // `https://sigillr.provr.dev:` splits at the scheme's colon; rebuild the key.
    assert_eq!(
        format!("{}:{}", entries[0].1, entries[0].2.trim_end_matches(':')),
        origin,
        "the entry is keyed by the origin"
    );
    assert_eq!(get(4, "issuer-url"), Some(origin));
    assert_eq!(get(4, "client-id"), Some("sigstore"));
    assert_eq!(get(4, "type"), Some("username"));
    assert_eq!(get(4, "subject-domain"), Some("sigillr.provr.dev"));
    assert!(
        m.iter().all(|(i, _, _)| [0, 2, 4].contains(i)),
        "nothing else is nested: {m:?}"
    );

    let page = read("docs/guide/sigstore.md");
    assert!(
        page.contains("](examples/fulcio-config.yaml)"),
        "sigstore.md links the sample"
    );
    // The page's own copy of the entry is the sample's.
    for line in sample.lines().filter(|l| !l.starts_with('#')) {
        assert!(page.contains(line), "sigstore.md shows `{line}`");
    }

    // The fault, once: a sample with the wrong subject domain fails.
    let wrong = sample.replace(
        "subject-domain: sigillr.provr.dev",
        "subject-domain: sigillr.provr.dev:443",
    );
    let m = members(&wrong).expect("parses");
    assert_ne!(
        m.iter()
            .find(|(_, k, _)| k == "subject-domain")
            .map(|(_, _, v)| v.as_str()),
        Some("sigillr.provr.dev")
    );
}

/// The shell commands of a page: its lines with `\` continuations joined.
fn commands(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for line in page.lines() {
        let t = line.trim();
        if let Some(head) = t.strip_suffix('\\') {
            cur.push_str(head);
            cur.push(' ');
        } else {
            cur.push_str(t);
            out.push(std::mem::take(&mut cur));
        }
    }
    out
}

/// What is wrong with a page's cosign signing: it names `signing-config create --oidc-provider`
/// and `sign-blob` with `--oidc-client-id`, and no `sign-blob` command carries `--oidc-issuer`.
fn signing_problems(page: &str) -> Vec<String> {
    let cmds = commands(page);
    let mut out = Vec::new();
    if !cmds
        .iter()
        .any(|c| c.contains("signing-config create") && c.contains("--oidc-provider"))
    {
        out.push("no `cosign signing-config create --oidc-provider`".to_owned());
    }
    let signs: Vec<&String> = cmds.iter().filter(|c| c.contains("sign-blob")).collect();
    if !signs
        .iter()
        .any(|c| c.contains("--signing-config") && c.contains("--oidc-client-id"))
    {
        out.push("no `sign-blob --signing-config … --oidc-client-id`".to_owned());
    }
    for c in signs.iter().filter(|c| c.contains("--oidc-issuer")) {
        out.push(format!("a sign-blob command with --oidc-issuer: {c}"));
    }
    out
}

/// DEF-046 R-8: the guide signs with cosign 3 through a signing config naming Sigillr as the OIDC
/// provider, the client `sigstore` (marked `dpop_exempt`) and a loopback redirect, and never passes
/// `--oidc-issuer` to `sign-blob`.
#[test]
fn sigstore_guide_signs_with_a_signing_config() {
    let page = read("docs/guide/sigstore.md");
    let found = signing_problems(&page);
    assert!(found.is_empty(), "{found:#?}");
    assert!(
        page.contains("dpop_exempt: true"),
        "the client entry is dpop_exempt"
    );
    assert!(
        page.contains("--oidc-redirect-url http://127.0.0.1:"),
        "a loopback redirect"
    );

    // The fault, once: the cosign 2 command fails.
    let old = "cosign sign-blob --oidc-issuer https://sigillr.provr.dev --oidc-client-id sigstore \\\n  --oidc-redirect-url http://127.0.0.1:0/auth/callback --bundle a.json a\n";
    assert_eq!(
        signing_problems(old).len(),
        3,
        "{:#?}",
        signing_problems(old)
    );
}

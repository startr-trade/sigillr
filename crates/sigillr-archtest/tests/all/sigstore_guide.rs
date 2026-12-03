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

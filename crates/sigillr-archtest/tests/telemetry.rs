//! The telemetry contract (FEAT-024): the recorders take no free text, and the attribute keys are
//! a closed, known set.

use sigillr_archtest::read;

/// The attribute keys a sigillr metric may carry.
const ALLOWED_KEYS: &[&str] = &["outcome", "by", "key", "result"];

/// Types that could carry free text into a metric.
const FORBIDDEN: &[&str] = &["&str", "String", "Cow", "Value", "KeyValue", "impl Into"];

/// The body of the first `impl <name> {` block in `src`, braces balanced.
fn impl_block<'a>(src: &'a str, name: &str) -> &'a str {
    let head = format!("impl {name} {{");
    let start = src
        .find(&head)
        .unwrap_or_else(|| panic!("no `{head}` found"))
        + head.len();
    let mut depth = 1usize;
    for (i, c) in src[start..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return &src[start..start + i];
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced `{head}`");
}

/// Every `pub fn` signature in `block`, from `pub fn` to the body's `{` (or `;`).
fn pub_fn_signatures(block: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = block;
    while let Some(i) = rest.find("pub fn ") {
        let sig = &rest[i..];
        let end = sig.find(['{', ';']).unwrap_or(sig.len());
        out.push(sig[..end].split_whitespace().collect::<Vec<_>>().join(" "));
        rest = &sig[end..];
    }
    out
}

/// R-2. No public recorder of `Metrics` takes a string or a value that could hold one, and every
/// attribute key is a known constant.
#[test]
fn metrics_api_takes_no_free_text() {
    let metrics = read("crates/sigillr-telemetry/src/metrics.rs");
    let sigs = pub_fn_signatures(impl_block(&metrics, "Metrics"));
    assert!(
        sigs.iter().any(|s| s.starts_with("pub fn registration(")),
        "the recorders were not found: {sigs:?}"
    );
    for sig in &sigs {
        for f in FORBIDDEN {
            assert!(!sig.contains(f), "`{sig}` takes `{f}`");
        }
    }
    for file in ["lib.rs", "labels.rs"] {
        let src = read(&format!("crates/sigillr-telemetry/src/{file}"));
        assert!(
            !src.contains("impl Metrics"),
            "{file} adds methods to Metrics outside metrics.rs"
        );
    }

    // Attribute keys: the `pub const X: &str = "...";` lines of labels.rs are exactly the allowed
    // keys, and metrics.rs builds every attribute from one of those constants, never a literal.
    let labels = read("crates/sigillr-telemetry/src/labels.rs");
    let mut consts: Vec<(String, String)> = labels
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub const "))
        .filter_map(|l| {
            let (name, rest) = l.split_once(": &str = \"")?;
            Some((name.to_owned(), rest.split('"').next()?.to_owned()))
        })
        .collect();
    consts.sort();
    let mut keys: Vec<&str> = consts.iter().map(|(_, v)| v.as_str()).collect();
    keys.sort();
    let mut allowed = ALLOWED_KEYS.to_vec();
    allowed.sort();
    assert_eq!(keys, allowed, "labels.rs attribute keys");
    let mut rest = metrics.as_str();
    let mut seen = 0;
    while let Some(i) = rest.find("KeyValue::new(") {
        let arg = rest[i + "KeyValue::new(".len()..]
            .split(',')
            .next()
            .unwrap()
            .trim();
        assert!(
            consts.iter().any(|(name, _)| name == arg),
            "metrics.rs builds an attribute with key `{arg}`, not a labels.rs constant"
        );
        seen += 1;
        rest = &rest[i + 1..];
    }
    assert!(seen > 0, "no attributes found in metrics.rs");
}

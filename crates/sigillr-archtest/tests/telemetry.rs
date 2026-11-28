//! The telemetry contract (FEAT-024): the recorders take no free text, and the attribute keys are
//! a closed, known set.

use sigillr_archtest::read;

/// The attribute keys a sigillr metric may carry.
const ALLOWED_KEYS: &[&str] = &[
    "outcome",
    "by",
    "key",
    "result",
    "active",
    "kind",
    "source",
    "operation",
];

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

/// The Prometheus names of the sigillr instruments (FEAT-024 metrics table).
const KNOWN_METRICS: &[&str] = &[
    "sigillr_registrations_total",
    "sigillr_revocations_total",
    "sigillr_lookups_total",
    "sigillr_index_rebuild_duration_seconds",
    "sigillr_index_rebuild_last_success_timestamp_seconds",
    // DEF-007
    "sigillr_registry_verified",
    "sigillr_registry_rehash_duration_seconds",
    "sigillr_registry_rehash_last_success_timestamp_seconds",
];

/// Resource attributes a dashboard may group by, besides the metric attribute keys.
const RESOURCE_LABELS: &[&str] = &["service_version", "service_instance_id"];

/// PromQL words the dashboards may use, and the `up` helper.
const PROMQL_WORDS: &[&str] = &[
    "sum", "count", "max", "min", "avg", "rate", "increase", "by", "without", "time", "up",
];

/// Every `expr` string anywhere under `v`.
fn exprs(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                match (k.as_str(), v) {
                    ("expr", serde_json::Value::String(s)) => out.push(s.clone()),
                    _ => exprs(v, out),
                }
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|v| exprs(v, out)),
        _ => {}
    }
}

/// The identifiers of a PromQL expression, with quoted strings and `[range]`s removed.
fn identifiers(expr: &str) -> Vec<String> {
    let mut cleaned = String::new();
    let mut skip_until = None;
    for c in expr.chars() {
        match skip_until {
            Some(end) if c == end => skip_until = None,
            Some(_) => {}
            None if c == '"' => skip_until = Some('"'),
            None if c == '[' => skip_until = Some(']'),
            None => cleaned.push(c),
        }
    }
    cleaned
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|t| t.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        .map(str::to_owned)
        .collect()
}

/// R-1 support (B-080, B-081). Both dashboards parse, have panels, and every query names only
/// sigillr's metrics and known label keys.
#[test]
fn dashboards_query_only_known_metrics() {
    for name in ["service-health", "release-view"] {
        let path = format!("deploy/dashboards/{name}.json");
        let json: serde_json::Value = serde_json::from_str(&read(&path))
            .unwrap_or_else(|e| panic!("{path} is not JSON: {e}"));
        let panels = json["panels"].as_array().map_or(0, Vec::len);
        assert!(panels > 0, "{path} has no panels");
        let mut found = Vec::new();
        exprs(&json, &mut found);
        assert!(found.len() >= panels, "{path}: a panel has no query");
        for expr in &found {
            for id in identifiers(expr) {
                let known = KNOWN_METRICS.contains(&id.as_str())
                    || ALLOWED_KEYS.contains(&id.as_str())
                    || RESOURCE_LABELS.contains(&id.as_str())
                    || PROMQL_WORDS.contains(&id.as_str());
                assert!(
                    known,
                    "{path}: `{id}` in `{expr}` is not a known metric or label"
                );
            }
        }
        let text = read(&path);
        assert!(
            text.contains("${datasource}"),
            "{path} does not use ${{datasource}}"
        );
    }
}

/// R-1: release.yml has a `dashboards` job that waits for `ci-green`, validates both dashboard
/// files, attaches them to the release, and applies them only when both Grafana secrets are set.
#[test]
fn dashboards_are_attached_to_release() {
    let text = read(".github/workflows/release.yml");
    let start = text
        .find("\n  dashboards:\n")
        .expect("release.yml has no `dashboards` job");
    // `dashboards` is the last job of the file.
    let body = &text[start..];
    assert!(
        body.contains("needs: [ci-green"),
        "dashboards must wait for ci-green"
    );
    for f in ["service-health", "release-view"] {
        assert!(body.contains(f), "the job does not name {f}");
        let path = format!("deploy/dashboards/{f}.json");
        assert!(!read(&path).is_empty(), "{path} is missing");
        assert!(
            body.contains(&format!("sigillr-${{version}}-{f}.json")),
            "the {f} asset is not named sigillr-<version>-{f}.json"
        );
    }
    assert!(
        body.contains("gh release upload"),
        "the dashboards are not attached"
    );
    assert!(body.contains("panels"), "the dashboards are not validated");
    assert!(
        body.contains("GRAFANA_URL") && body.contains("GRAFANA_TOKEN") && body.contains("-z"),
        "applying must depend on both Grafana secrets being set"
    );
    assert!(
        body.contains("inputs.dry_run"),
        "attaching must be skipped on a dry run"
    );
}

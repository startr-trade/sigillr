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
    "event",
    // FEAT-048: the closed RateClass label of the rate-limit counter.
    "class",
    // MNT-008: the request histogram's and the pool gauges' closed labels.
    "host",
    "route",
    "status",
    "database",
    "state",
    // FTR-025: how a packing pass stored an object (delta or full).
    "stored",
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
    "sigillr_index_rebuild_last_success_seconds",
    // FTR-024
    "sigillr_index_build_identities_done",
    "sigillr_index_build_identities_total",
    // DEF-007
    "sigillr_registry_verified",
    "sigillr_registry_rehash_duration_seconds",
    "sigillr_registry_rehash_last_success_timestamp_seconds",
    // FTR-013
    "sigillr_ca_held_keys",
    // DEF-026
    "sigillr_registry_loose_objects",
    "sigillr_registry_packs",
    "sigillr_registry_disk_bytes",
    // DEF-027
    "sigillr_registry_commit_duration_seconds_bucket",
    // MNT-008
    "sigillr_registry_commit_duration_seconds_sum",
    "sigillr_http_server_duration_seconds_bucket",
    "sigillr_http_server_duration_seconds_count",
    "sigillr_db_pool_connections",
    "sigillr_db_pool_waiting",
    "sigillr_db_pool_max",
    "sigillr_slow_hash_in_use",
    "sigillr_slow_hash_limit",
    // FEAT-036
    "sigillr_disable_events_total",
    "sigillr_disable_pending",
    "sigillr_disable_overdue_seconds",
    "sigillr_disable_purge_failures_total",
    // FEAT-048, FTR-029
    "sigillr_reports_open",
    "sigillr_reports_oldest_open_age_seconds",
];

/// Resource attributes a dashboard may group by, besides the metric attribute keys.
const RESOURCE_LABELS: &[&str] = &["service_version", "service_instance_id"];

/// A histogram's bucket bound, which a quantile groups by (DEF-027).
const BUCKET_LABEL: &str = "le";

/// PromQL words the dashboards may use, and the `up` helper.
const PROMQL_WORDS: &[&str] = &[
    "sum",
    "count",
    "max",
    "min",
    "avg",
    "rate",
    "increase",
    "by",
    "without",
    "time",
    "up",
    // DEF-027
    "histogram_quantile",
    // MNT-008
    "avg_over_time",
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
                    || id == BUCKET_LABEL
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

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The `recorder:` values of `deploy/observability/known-gaps.yaml`, read line by line.
fn listed_recorders() -> Vec<String> {
    read("deploy/observability/known-gaps.yaml")
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let l = l.strip_prefix("- ").unwrap_or(l);
            let v = l.strip_prefix("recorder:")?;
            let v = v.split('#').next().unwrap_or("").trim();
            (!v.is_empty()).then(|| v.trim_matches(['"', '\'']).to_owned())
        })
        .collect()
}

/// FTR-007 R-2 support. Every recorder of `Metrics` (each `pub fn` but `new` and `noop`) is
/// called as `.<name>(` in some `crates/*/src/**/*.rs` outside `sigillr-telemetry`, or is listed
/// in `deploy/observability/known-gaps.yaml` as `kind: uncalled`; a listed recorder that now
/// has a caller is a stale entry to remove.
#[test]
fn telemetry_recorders_have_callers() {
    let metrics = read("crates/sigillr-telemetry/src/metrics.rs");
    let recorders: Vec<String> = pub_fn_signatures(impl_block(&metrics, "Metrics"))
        .iter()
        .filter_map(|s| {
            let name = s.strip_prefix("pub fn ")?.split(['(', '<']).next()?.trim();
            (!matches!(name, "new" | "noop")).then(|| name.to_owned())
        })
        .collect();
    assert!(
        recorders.iter().any(|r| r == "registration"),
        "the recorders were not found: {recorders:?}"
    );
    let mut files = Vec::new();
    let crates = sigillr_archtest::repo_root().join("crates");
    for c in std::fs::read_dir(&crates).expect("crates/").flatten() {
        if c.file_name() == "sigillr-telemetry" {
            continue;
        }
        rust_files(&c.path().join("src"), &mut files);
    }
    let sources: Vec<String> = files
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    let listed = listed_recorders();
    for l in &listed {
        assert!(
            recorders.contains(l),
            "known-gaps.yaml lists recorder `{l}`, which `impl Metrics` does not have"
        );
    }
    let mut uncalled = Vec::new();
    let mut stale = Vec::new();
    for r in &recorders {
        let call = format!(".{r}(");
        let called = sources.iter().any(|s| s.contains(&call));
        match (called, listed.contains(r)) {
            (false, false) => uncalled.push(r.clone()),
            (true, true) => stale.push(r.clone()),
            _ => {}
        }
    }
    assert!(
        uncalled.is_empty() && stale.is_empty(),
        "recorders with no caller, not listed in deploy/observability/known-gaps.yaml: {uncalled:?}; \
         listed as uncalled but now called (remove the entry): {stale:?}"
    );
}

/// The items of the release line this tree is (v0.2.0, the first working release), as the board
/// lists them. A known gap closed by one of them is owed before the release, not a known gap.
const THIS_RELEASE: &[&str] = &[
    "DEF-007", "DEF-008", "DOC-001", "FEAT-010", "FEAT-011", "FEAT-012", "FEAT-013", "FEAT-014",
    "FEAT-016", "FEAT-017", "FEAT-018", "FEAT-019", "FEAT-020", "FEAT-021", "FEAT-022", "FEAT-023",
    "FEAT-024", "FEAT-025", "FEAT-026", "FEAT-032", "FEAT-033", "FEAT-037", "FTR-001", "FTR-003",
    "FTR-004", "FTR-007", "FTR-008", "FTR-009", "FTR-010", "FTR-011", "FTR-012", "FTR-013",
    "MNT-003", "MNT-006",
];

/// MNT-006 R-3: every entry of `deploy/observability/known-gaps.yaml` has a `closed_by` that names
/// an item of a later release, so every metric an alert or panel of this release reads is
/// recorded (`telemetry_recorders_have_callers` checks the recorders themselves).
#[test]
fn known_gaps_list_only_later_items() {
    let text = read("deploy/observability/known-gaps.yaml");
    let entries: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .filter(|l| l.trim_start().starts_with("- "))
        .collect();
    let closers: Vec<String> = text
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| {
            let v = l.strip_prefix("closed_by:")?;
            Some(v.split('#').next().unwrap_or("").trim().to_owned())
        })
        .collect();
    assert_eq!(
        closers.len(),
        entries.len(),
        "every known gap names the item that closes it (closed_by): {closers:?}"
    );
    let owed: Vec<&String> = closers
        .iter()
        .filter(|c| c.is_empty() || THIS_RELEASE.contains(&c.as_str()))
        .collect();
    assert!(
        owed.is_empty(),
        "known-gaps.yaml lists gaps closed by items of this release (build them instead): {owed:?}"
    );
}

/// FTR-029 R-3: the threshold of the rule `ReportsLeftOpen` is the number of days the guide's
/// reporting page states, times 86,400 seconds.
#[test]
fn reports_left_open_threshold_matches_guide() {
    let rules = read("deploy/alerts/sigillr.rules.yaml");
    let after = rules
        .split("alert: ReportsLeftOpen")
        .nth(1)
        .expect("the rule ReportsLeftOpen is shipped");
    let expr = after
        .lines()
        .find_map(|l| l.trim().strip_prefix("expr:"))
        .expect("the rule has an expr");
    let (metric, seconds) = expr.split_once('>').expect("a bare comparison");
    assert_eq!(metric.trim(), "sigillr_reports_oldest_open_age_seconds");
    let seconds: u64 = seconds.trim().parse().expect("a whole number of seconds");

    let guide = read("docs/guide/reporting.md");
    let section = guide
        .split("### Watching for open reports")
        .nth(1)
        .expect("the guide has the section Watching for open reports");
    let words: Vec<&str> = section.split_whitespace().collect();
    let days: Vec<u64> = words
        .windows(4)
        .filter(|w| w[0] == "older" && w[1] == "than" && w[3].starts_with("day"))
        .map(|w| w[2].parse().expect("a number of days"))
        .collect();
    assert_eq!(
        days.len(),
        1,
        "the section states the threshold once: {days:?}"
    );
    assert_eq!(days[0] * 86_400, seconds, "the guide and the rule agree");
}

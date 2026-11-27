//! Walks a Grafana dashboard's panels and resolves each target's datasource (FTR-007 T2).

use std::path::Path;

use serde_json::Value;

use super::finding::{Finding, Subject};

/// The datasource kinds the check can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DsKind {
    Prometheus,
    Loki,
    Tempo,
}

impl DsKind {
    /// The kind for a Grafana datasource type, if the check reads it.
    pub fn from_type(t: &str) -> Option<DsKind> {
        match t {
            "prometheus" => Some(DsKind::Prometheus),
            "loki" => Some(DsKind::Loki),
            "tempo" => Some(DsKind::Tempo),
            _ => None,
        }
    }

    /// Grafana's datasource type.
    pub fn as_type(self) -> &'static str {
        match self {
            DsKind::Prometheus => "prometheus",
            DsKind::Loki => "loki",
            DsKind::Tempo => "tempo",
        }
    }
}

/// One query of one panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PanelQuery {
    pub dashboard_uid: String,
    pub panel_id: u64,
    pub title: String,
    pub ref_id: String,
    pub kind: DsKind,
    /// A fixed datasource uid, when the target names one.
    pub ds_uid: Option<String>,
    /// The datasource variable, when the target names one (`${datasource}`).
    pub ds_var: Option<String>,
    /// The query text (`expr` for Prometheus and Loki, `query` for Tempo).
    pub text: String,
}

impl PanelQuery {
    /// The finding subject for this query's panel.
    pub fn subject(&self) -> Subject {
        Subject::Panel {
            dashboard_uid: self.dashboard_uid.clone(),
            panel_id: self.panel_id,
            title: self.title.clone(),
        }
    }
}

/// The name of a `${name}` or `$name` reference, if `uid` is one.
fn var_ref(uid: &str) -> Option<&str> {
    uid.strip_prefix("${")
        .and_then(|r| r.strip_suffix('}'))
        .or_else(|| uid.strip_prefix('$'))
}

/// The `$var` and `${var}` names `text` uses, Grafana's `$__…` built-ins excluded.
fn variables(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let (start, braced) = if b.get(i + 1) == Some(&b'{') {
                (i + 2, true)
            } else {
                (i + 1, false)
            };
            let mut j = start;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            let name = &text[start..j];
            let ok_start = name
                .as_bytes()
                .first()
                .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_');
            if ok_start && !name.starts_with("__") && (!braced || b.get(j).is_some()) {
                out.push(name.to_owned());
            }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }
    out
}

/// Every panel, the ones nested in collapsed rows included, in order.
fn panels(dashboard: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    for p in dashboard["panels"].as_array().into_iter().flatten() {
        out.push(p);
        for inner in p["panels"].as_array().into_iter().flatten() {
            out.push(inner);
        }
    }
    out
}

/// Every query of `dashboard`, or a `Fail` finding for each panel or target the check cannot
/// read: a panel with no target, a datasource the check does not read (`-- Mixed --` and
/// `-- Dashboard --` included), or a variable other than a datasource variable.
pub fn dashboard_queries(dashboard: &Value) -> Result<Vec<PanelQuery>, Vec<Finding>> {
    let uid = dashboard["uid"].as_str().unwrap_or("").to_owned();
    // The datasource variables, with the kind each one's `query` gives.
    let ds_vars: Vec<(String, Option<DsKind>)> = dashboard["templating"]["list"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|v| v["type"] == "datasource")
        .filter_map(|v| {
            Some((
                v["name"].as_str()?.to_owned(),
                v["query"].as_str().and_then(DsKind::from_type),
            ))
        })
        .collect();
    let mut out = Vec::new();
    let mut fails = Vec::new();
    for p in panels(dashboard) {
        let ty = p["type"].as_str().unwrap_or("");
        if matches!(ty, "row" | "text") {
            continue;
        }
        let panel_id = p["id"].as_u64().unwrap_or(0);
        let title = p["title"].as_str().unwrap_or("").to_owned();
        let subject = || Subject::Panel {
            dashboard_uid: uid.clone(),
            panel_id,
            title: title.clone(),
        };
        let targets: Vec<&Value> = p["targets"].as_array().into_iter().flatten().collect();
        if targets.is_empty() {
            fails.push(Finding::fail(subject(), None, "the panel has no query"));
            continue;
        }
        for t in targets {
            if t["hide"] == true {
                continue;
            }
            let ds = if t["datasource"].is_null() {
                &p["datasource"]
            } else {
                &t["datasource"]
            };
            let (ds_type, ds_uid_raw) = match ds {
                Value::Object(_) => (ds["type"].as_str(), ds["uid"].as_str()),
                Value::String(s) => (None, Some(s.as_str())),
                _ => (None, None),
            };
            let ref_id = t["refId"].as_str().unwrap_or("").to_owned();
            let (kind, ds_uid, ds_var) = match ds_uid_raw.and_then(var_ref) {
                Some(name) => match ds_vars.iter().find(|(n, _)| n == name) {
                    Some((_, Some(kind))) => (*kind, None, Some(name.to_owned())),
                    Some((_, None)) => {
                        fails.push(Finding::fail(
                            subject(),
                            None,
                            format!(
                                "datasource variable `${name}` is not of a kind the check reads"
                            ),
                        ));
                        continue;
                    }
                    None => {
                        fails.push(Finding::fail(
                            subject(),
                            None,
                            format!("datasource `${name}` is not a datasource variable"),
                        ));
                        continue;
                    }
                },
                None => {
                    let kind = ds_type.and_then(DsKind::from_type);
                    match (kind, ds_uid_raw) {
                        (Some(kind), uid)
                            if !matches!(uid, Some("-- Mixed --" | "-- Dashboard --")) =>
                        {
                            (kind, uid.map(str::to_owned), None)
                        }
                        _ => {
                            let what = ds_uid_raw.or(ds_type).unwrap_or("none");
                            fails.push(Finding::fail(
                                subject(),
                                None,
                                format!("datasource `{what}` is not prometheus, loki or tempo"),
                            ));
                            continue;
                        }
                    }
                }
            };
            let field = if kind == DsKind::Tempo {
                "query"
            } else {
                "expr"
            };
            let text = t[field].as_str().unwrap_or("").to_owned();
            if text.trim().is_empty() {
                fails.push(Finding::fail(
                    subject(),
                    None,
                    format!("target {ref_id} has no {field}"),
                ));
                continue;
            }
            let mut bad = false;
            for v in variables(&text) {
                if !ds_vars.iter().any(|(n, _)| *n == v) {
                    fails.push(Finding::fail(
                        subject(),
                        None,
                        format!("variable `${v}` cannot be filled by the check"),
                    ));
                    bad = true;
                }
            }
            if bad {
                continue;
            }
            out.push(PanelQuery {
                dashboard_uid: uid.clone(),
                panel_id,
                title: title.clone(),
                ref_id,
                kind,
                ds_uid,
                ds_var,
                text,
            });
        }
    }
    if fails.is_empty() {
        Ok(out)
    } else {
        Err(fails)
    }
}

/// `deploy/dashboards/*.json` under `root`, sorted by file name; panics on a file that is not
/// JSON (the repository's own files).
pub fn load_repo_dashboards(root: &Path) -> Vec<(String, Value)> {
    let dir = root.join("deploy/dashboards");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let text =
                std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            let v: Value = serde_json::from_str(&text)
                .unwrap_or_else(|e| panic!("{} is not JSON: {e}", p.display()));
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            (name, v)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn root() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn dashboard_queries_resolve_datasource_variable() {
        let files = load_repo_dashboards(&root());
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["release-view.json", "service-health.json"]);
        let mut all = Vec::new();
        for (name, d) in &files {
            let q = dashboard_queries(d).unwrap_or_else(|f| panic!("{name}: {f:?}"));
            all.extend(q);
        }
        assert_eq!(all.len(), 13, "{all:#?}");
        for q in &all {
            assert_eq!(q.kind, DsKind::Prometheus, "{q:?}");
            assert_eq!(q.ds_var.as_deref(), Some("datasource"), "{q:?}");
            assert_eq!(q.ds_uid, None, "{q:?}");
            assert!(!q.text.is_empty() && !q.ref_id.is_empty(), "{q:?}");
        }
    }

    fn dash(panels: Value) -> Value {
        json!({
            "uid": "t",
            "templating": {"list": [{"name": "ds", "type": "datasource", "query": "loki"}]},
            "panels": panels,
        })
    }

    #[test]
    fn dashboard_queries_refuse_unknown_variable() {
        let d = dash(json!([
            {"id": 1, "type": "timeseries", "title": "a",
             "datasource": {"type": "loki", "uid": "${ds}"},
             "targets": [{"refId": "A", "expr": "sum(count_over_time({job=\"$job\"}[$__interval]))"}]},
            {"id": 2, "type": "timeseries", "title": "b",
             "datasource": {"type": "datasource", "uid": "-- Mixed --"},
             "targets": [{"refId": "A", "expr": "x"}]},
            {"id": 3, "type": "stat", "title": "c", "targets": []},
            {"id": 4, "type": "timeseries", "title": "d",
             "targets": [{"refId": "A", "datasource": {"type": "prometheus", "uid": "p1"},
                          "expr": "label_replace(up, \"a\", \"$1\", \"b\", \"(.*)\") * on() ${ds}"}]},
        ]));
        let f = dashboard_queries(&d).expect_err("refused");
        let lines: Vec<String> = f.iter().map(ToString::to_string).collect();
        assert_eq!(f.len(), 3, "{lines:#?}");
        assert!(
            lines[0].contains("t#1")
                && lines[0].contains("variable `$job` cannot be filled by the check"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("t#2") && lines[1].contains("-- Mixed --"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("t#3") && lines[2].contains("no query"),
            "{lines:?}"
        );
    }

    #[test]
    fn dashboard_queries_walk_collapsed_rows() {
        let d = dash(json!([
            {"id": 1, "type": "text", "title": "about"},
            {"id": 2, "type": "row", "title": "more", "collapsed": true, "panels": [
                {"id": 3, "type": "logs", "title": "logs",
                 "datasource": {"type": "loki", "uid": "$ds"},
                 "targets": [{"refId": "A", "expr": "{service_name=\"sigillr\"}"},
                             {"refId": "B", "expr": "{x=\"y\"}", "hide": true}]},
                {"id": 4, "type": "traces", "title": "traces",
                 "targets": [{"refId": "A", "datasource": {"type": "tempo", "uid": "t1"},
                              "query": "{ resource.service.name = \"sigillr\" }"}]},
            ]},
        ]));
        let q = dashboard_queries(&d).expect("readable");
        assert_eq!(q.len(), 2, "{q:#?}");
        assert_eq!((q[0].panel_id, q[0].kind), (3, DsKind::Loki));
        assert_eq!(q[0].ds_var.as_deref(), Some("ds"));
        assert_eq!((q[1].panel_id, q[1].kind), (4, DsKind::Tempo));
        assert_eq!(q[1].ds_uid.as_deref(), Some("t1"));
        assert!(q[1].text.contains("resource.service.name"));
    }
}

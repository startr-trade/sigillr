//! The guide's not-driven table (DEF-030 T1): the panels and rules the scripted traffic leaves at
//! 0, each named by id with its reason in `docs/guide/observability-check.md`, section "What the
//! scripted traffic does not drive". In local mode the check asserts that every panel and rule of
//! its input either showed data or is in the table, and that no row names a panel or rule that
//! showed data or that the shipped files no longer hold.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::dashboards::{dashboard_queries, load_repo_dashboards};
use super::finding::{Finding, Level, Subject};
use super::rules::{AlertRule, load_rules};

/// The guide's section that holds the table.
pub const SECTION: &str = "### What the scripted traffic does not drive";
/// The guide, relative to the repository root.
pub const GUIDE: &str = "docs/guide/observability-check.md";

/// One row: `<dashboard uid>#<panel id>` or `<group>/<alert>`, and why the scenario leaves it at 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub reason: String,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The id a finding's subject is listed by, if it is a panel or a rule.
pub fn subject_id(s: &Subject) -> Option<String> {
    match s {
        Subject::Panel {
            dashboard_uid,
            panel_id,
            ..
        } => Some(format!("{dashboard_uid}#{panel_id}")),
        Subject::Rule { group, alert } => Some(format!("{group}/{alert}")),
        Subject::Scenario => None,
    }
}

/// An id is `<uid>#<number>` or `<group>/<alert>`, without spaces.
fn valid_id(id: &str) -> bool {
    if id.is_empty() || id.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some((uid, n)) = id.split_once('#') {
        return !uid.is_empty() && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    }
    matches!(id.split_once('/'), Some((g, a)) if !g.is_empty() && !a.is_empty() && !a.contains('/'))
}

/// The rows of the table under [`SECTION`] in the guide's text. The first column holds the id in
/// backticks, the second the reason; a row without a reason, a malformed id or a repeated id is
/// an error, and so is a section without a table.
pub fn parse_not_driven(md: &str) -> Result<Vec<Row>, String> {
    let start = md
        .lines()
        .position(|l| l.trim_end() == SECTION)
        .ok_or_else(|| format!("no section \"{SECTION}\""))?;
    let mut rows = Vec::new();
    let mut in_table = false;
    let mut seen = BTreeSet::new();
    for line in md.lines().skip(start + 1) {
        let t = line.trim();
        if t.starts_with('#') {
            break;
        }
        if !t.starts_with('|') {
            if in_table {
                break;
            }
            continue;
        }
        let cells: Vec<&str> = t.trim_matches('|').split('|').map(str::trim).collect();
        if !in_table {
            // The header row, then the separator row.
            in_table = true;
            continue;
        }
        if cells
            .iter()
            .all(|c| c.chars().all(|ch| ch == '-' || ch == ':'))
        {
            continue;
        }
        let id = cells
            .first()
            .and_then(|c| c.strip_prefix('`'))
            .and_then(|c| c.strip_suffix('`'))
            .ok_or_else(|| format!("row {t:?}: the first cell is not an id in backticks"))?;
        if !valid_id(id) {
            return Err(format!(
                "row {t:?}: {id} is neither <dashboard uid>#<panel id> nor <group>/<alert>"
            ));
        }
        let reason = cells.get(1).copied().unwrap_or("");
        if reason.is_empty() {
            return Err(format!("row {id} gives no reason"));
        }
        if !seen.insert(id.to_owned()) {
            return Err(format!("row {id} appears twice"));
        }
        rows.push(Row {
            id: id.to_owned(),
            reason: reason.to_owned(),
        });
    }
    if !in_table {
        return Err(format!("section \"{SECTION}\" has no table"));
    }
    Ok(rows)
}

/// The rows of the repository's guide.
pub fn load_not_driven(root: &Path) -> Result<Vec<Row>, String> {
    let p = root.join(GUIDE);
    let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    parse_not_driven(&text).map_err(|e| format!("{GUIDE}: {e}"))
}

/// The ids of the panels (with a query) and rules `dashboards` and `rules` hold.
pub fn subject_ids(dashboards: &[serde_json::Value], rules: &[AlertRule]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for d in dashboards {
        if let Ok(q) = dashboard_queries(d) {
            out.extend(q.iter().filter_map(|q| subject_id(&q.subject())));
        }
    }
    for r in rules {
        out.insert(format!("{}/{}", r.group, r.alert));
    }
    out
}

/// The ids of the shipped dashboards' panels and the shipped rules.
pub fn shipped_ids(root: &Path) -> Result<BTreeSet<String>, String> {
    let dashboards: Vec<serde_json::Value> = load_repo_dashboards(root)
        .into_iter()
        .map(|(_, d)| d)
        .collect();
    let rules = load_rules(&root.join("deploy/alerts/sigillr.rules.yaml"))?;
    Ok(subject_ids(&dashboards, &rules))
}

/// A note that says the scenario did not move a metric the subject reads.
fn quiet_note(f: &Finding) -> bool {
    f.level == Level::Note && (f.what.contains("stayed 0") || f.what.contains("has no sample"))
}

/// The findings of the table against one local run. `checked` are the ids of the run's panels
/// and rules, `shipped` those of the repository's files, `findings` the run's own findings.
///
/// - A checked panel or rule with a "stayed 0" or "no sample" note that the table does not list
///   fails: neither driven nor listed.
/// - A row whose id the shipped files do not hold fails (checked only when the run holds at
///   least one shipped panel or rule, so a canary run is not judged by it).
/// - A row whose panel or rule was checked and showed data (no such note, no failure, no gap)
///   fails: it is listed but driven.
pub fn table_findings(
    checked: &BTreeSet<String>,
    shipped: &BTreeSet<String>,
    findings: &[Finding],
    rows: &[Row],
) -> Vec<Finding> {
    let listed: BTreeSet<&str> = rows.iter().map(|r| r.id.as_str()).collect();
    let mut quiet: Vec<(String, &Finding)> = Vec::new();
    let mut judged: BTreeSet<String> = BTreeSet::new();
    for f in findings {
        let Some(id) = subject_id(&f.subject) else {
            continue;
        };
        if quiet_note(f) {
            if !quiet.iter().any(|(q, _)| *q == id) {
                quiet.push((id.clone(), f));
            }
        } else if f.level != Level::Note {
            judged.insert(id);
        }
    }
    let mut out = Vec::new();
    for (id, f) in &quiet {
        if checked.contains(id) && !judged.contains(id) && !listed.contains(id.as_str()) {
            out.push(Finding::fail(
                f.subject.clone(),
                f.metric.as_deref(),
                format!(
                    "{}: neither driven by the scripted traffic nor listed in the not-driven table of {GUIDE}",
                    f.what
                ),
            ));
        }
    }
    let quiet_ids: BTreeSet<&str> = quiet.iter().map(|(id, _)| id.as_str()).collect();
    let judge_rows = !checked.is_disjoint(shipped);
    for r in rows {
        if judge_rows && !shipped.contains(&r.id) {
            out.push(Finding::fail(
                Subject::Scenario,
                None,
                format!(
                    "the not-driven table of {GUIDE} names {}, which the shipped dashboards and rules do not hold: remove the row",
                    r.id
                ),
            ));
        } else if checked.contains(&r.id)
            && !quiet_ids.contains(r.id.as_str())
            && !judged.contains(&r.id)
        {
            out.push(Finding::fail(
                Subject::Scenario,
                None,
                format!(
                    "the not-driven table of {GUIDE} lists {}, which showed data in this run: remove the row",
                    r.id
                ),
            ));
        }
    }
    out
}

/// [`table_findings`] for a local run over `dashboards` and `rules`, with the repository's guide
/// and shipped files; a guide or file that cannot be read is one `Fail`.
pub fn repo_table_findings(
    dashboards: &[serde_json::Value],
    rules: &[AlertRule],
    findings: &[Finding],
) -> Vec<Finding> {
    let root = repo_root();
    let rows = match load_not_driven(&root) {
        Ok(r) => r,
        Err(e) => return vec![Finding::fail(Subject::Scenario, None, e)],
    };
    let shipped = match shipped_ids(&root) {
        Ok(s) => s,
        Err(e) => return vec![Finding::fail(Subject::Scenario, None, e)],
    };
    table_findings(&subject_ids(dashboards, rules), &shipped, findings, &rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn panel(uid: &str, id: u64) -> Subject {
        Subject::Panel {
            dashboard_uid: uid.into(),
            panel_id: id,
            title: "t".into(),
        }
    }

    fn rule(g: &str, a: &str) -> Subject {
        Subject::Rule {
            group: g.into(),
            alert: a.into(),
        }
    }

    fn note(s: Subject, what: &str) -> Finding {
        Finding {
            level: Level::Note,
            subject: s,
            metric: Some("m".into()),
            what: what.into(),
        }
    }

    fn ids(v: &[&str]) -> BTreeSet<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn not_driven_table_parses_ids_and_reasons() {
        let md = format!(
            "# x\n\n{SECTION}\n\nSome text.\n\n| Panel or rule | Reason |\n|---|---|\n| `d#4` | no revocation |\n| `g/A` | needs a failing KMS |\n\n## Next\n| `x#1` | not read |\n"
        );
        let rows = parse_not_driven(&md).expect("parses");
        assert_eq!(
            rows,
            [
                Row {
                    id: "d#4".into(),
                    reason: "no revocation".into()
                },
                Row {
                    id: "g/A".into(),
                    reason: "needs a failing KMS".into()
                },
            ]
        );
        let head = format!("{SECTION}\n\n| Id | Reason |\n|---|---|\n");
        assert!(parse_not_driven(&format!("{head}| `d#4` |  |\n")).is_err());
        assert!(parse_not_driven(&format!("{head}| d#4 | r |\n")).is_err());
        assert!(parse_not_driven(&format!("{head}| `d#x` | r |\n")).is_err());
        assert!(parse_not_driven(&format!("{head}| `d#4` | r |\n| `d#4` | r |\n")).is_err());
        assert!(parse_not_driven(&format!("{SECTION}\n\nNo table.\n")).is_err());
        assert!(parse_not_driven("# no section\n").is_err());
    }

    #[test]
    fn table_findings_name_unlisted_listed_driven_and_stale() {
        let checked = ids(&["d#1", "d#2", "d#3", "g/A", "g/B"]);
        let shipped = ids(&["d#1", "d#2", "d#3", "g/A", "g/B"]);
        let findings = vec![
            note(
                panel("d", 1),
                "metric m stayed 0 (not driven by the scenario)",
            ),
            note(
                rule("g", "A"),
                "metric m stayed 0 (not driven by the scenario)",
            ),
            note(panel("d", 3), "metric m has no sample over the window"),
            Finding::fail(panel("d", 3), Some("m"), "metric m has no series"),
        ];
        let rows = vec![
            Row {
                id: "d#1".into(),
                reason: "r".into(),
            },
            Row {
                id: "d#2".into(),
                reason: "r".into(),
            },
            Row {
                id: "d#9".into(),
                reason: "r".into(),
            },
        ];
        let out = table_findings(&checked, &shipped, &findings, &rows);
        let lines: Vec<String> = out.iter().map(ToString::to_string).collect();
        assert_eq!(out.len(), 3, "{lines:#?}");
        assert!(
            lines[0].contains("rule g/A") && lines[0].contains("neither driven"),
            "{lines:#?}"
        );
        assert!(
            lines[1].contains("lists d#2") && lines[1].contains("showed data"),
            "{lines:#?}"
        );
        assert!(
            lines[2].contains("names d#9") && lines[2].contains("do not hold"),
            "{lines:#?}"
        );
        assert!(out.iter().all(|f| f.level == Level::Fail));
        // A canary run holds no shipped panel or rule: stale rows are not its concern.
        let canary = table_findings(&ids(&["c#1"]), &shipped, &[], &rows);
        assert!(canary.is_empty(), "{canary:#?}");
    }

    #[test]
    fn subject_ids_name_shipped_panels_and_rules() {
        let s = shipped_ids(&repo_root()).expect("shipped files");
        assert!(s.contains("sigillr-service-health#24"), "{s:#?}");
        assert!(
            s.contains("sigillr-capacity/SigillrDbPoolWaiting"),
            "{s:#?}"
        );
        assert!(
            !s.contains("sigillr-service-health#20"),
            "a row has no query"
        );
    }
}

//! The observability guide's not-driven table (DEF-030 R-1): every panel and rule it names exists
//! in the shipped dashboards and rules, so a stale id fails without Docker. Whether each listed
//! panel or rule really stays at 0, and whether every quiet one is listed, is the observability
//! check's own run (`make obs-check`).

use std::collections::BTreeSet;

use serde_json::Value;
use sigillr_archtest::read;

const GUIDE: &str = "docs/guide/observability-check.md";
const SECTION: &str = "### What the scripted traffic does not drive";

/// The ids in the first column of the table under [`SECTION`], each with a non-empty reason.
fn table_ids(md: &str) -> Result<Vec<String>, String> {
    let start = md
        .lines()
        .position(|l| l.trim_end() == SECTION)
        .ok_or_else(|| format!("no section \"{SECTION}\""))?;
    let mut ids = Vec::new();
    let mut in_table = false;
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
        if cells.get(1).is_none_or(|r| r.is_empty()) {
            return Err(format!("row {id} gives no reason"));
        }
        if ids.iter().any(|i| i == id) {
            return Err(format!("row {id} appears twice"));
        }
        ids.push(id.to_owned());
    }
    if !in_table {
        return Err(format!("section \"{SECTION}\" has no table"));
    }
    Ok(ids)
}

fn panels(uid: &str, v: &Value, out: &mut BTreeSet<String>) {
    for p in v.as_array().into_iter().flatten() {
        match p["type"].as_str() {
            Some("row") => panels(uid, &p["panels"], out),
            Some("text") => {}
            _ => {
                if let Some(id) = p["id"].as_u64() {
                    out.insert(format!("{uid}#{id}"));
                }
            }
        }
    }
}

/// `<uid>#<panel id>` of every shipped panel and `<group>/<alert>` of every shipped rule.
fn shipped_ids(dashboards: &[&str], rules: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for text in dashboards {
        let d: Value = serde_json::from_str(text).expect("dashboard JSON");
        let uid = d["uid"].as_str().expect("dashboard uid");
        panels(uid, &d["panels"], &mut out);
    }
    let value = |l: &str, key: &str| {
        l.trim()
            .strip_prefix("- ")
            .and_then(|l| l.strip_prefix(key))
            .map(|v| v.split('#').next().unwrap_or("").trim().to_owned())
    };
    let mut group = String::new();
    for l in rules.lines() {
        if let Some(g) = value(l, "name:") {
            group = g;
        } else if let Some(a) = value(l, "alert:") {
            out.insert(format!("{group}/{a}"));
        }
    }
    out
}

/// The ids the table names that `shipped` does not hold.
fn stale(md: &str, shipped: &BTreeSet<String>) -> Result<Vec<String>, String> {
    Ok(table_ids(md)?
        .into_iter()
        .filter(|id| !shipped.contains(id))
        .collect())
}

/// R-1: the guide's table parses, and every id in it is a shipped panel or rule; a table naming
/// an id the files do not hold is refused.
#[test]
fn guide_not_driven_list_matches_dashboards_and_rules() {
    let service = read("deploy/dashboards/service-health.json");
    let release = read("deploy/dashboards/release-view.json");
    let rules = read("deploy/alerts/sigillr.rules.yaml");
    let shipped = shipped_ids(&[&service, &release], &rules);
    assert!(
        shipped.contains("sigillr-service-health#24"),
        "{shipped:#?}"
    );
    assert!(shipped.contains("sigillr-release-view#4"), "{shipped:#?}");
    assert!(
        shipped.contains("sigillr-capacity/SigillrDbPoolWaiting"),
        "{shipped:#?}"
    );
    assert!(
        !shipped.contains("sigillr-service-health#20"),
        "a row is not a panel"
    );

    let guide = read(GUIDE);
    let ids = table_ids(&guide).unwrap_or_else(|e| panic!("{GUIDE}: {e}"));
    assert!(!ids.is_empty(), "{GUIDE}: the not-driven table is empty");
    let gone = stale(&guide, &shipped).unwrap();
    assert!(
        gone.is_empty(),
        "{GUIDE}: the not-driven table names what the shipped dashboards and rules do not hold: {gone:?}"
    );
    assert!(
        !guide.contains(" of the 17 panels") && !guide.contains(" of the 7 rules"),
        "{GUIDE}: the section names panels and rules by id, without counts"
    );

    // A stale id, a row without a reason and a missing table are refused.
    let head = format!("{SECTION}\n\n| Panel or rule | Why |\n|---|---|\n");
    assert_eq!(
        stale(
            &format!("{head}| `sigillr-service-health#99` | gone |\n"),
            &shipped
        )
        .unwrap(),
        ["sigillr-service-health#99"]
    );
    assert_eq!(
        stale(
            &format!("{head}| `sigillr-capacity/NoSuchAlert` | gone |\n"),
            &shipped
        )
        .unwrap(),
        ["sigillr-capacity/NoSuchAlert"]
    );
    assert!(table_ids(&format!("{head}| `sigillr-service-health#2` |  |\n")).is_err());
    assert!(table_ids(&format!("{SECTION}\n\nNo table.\n")).is_err());
}

/// FTR-029 R-5: the table lists the rule `ReportsLeftOpen`, which the scripted traffic does not
/// drive (it files no report), and the rule is a shipped one.
#[test]
fn not_driven_table_names_reports_left_open() {
    let service = read("deploy/dashboards/service-health.json");
    let release = read("deploy/dashboards/release-view.json");
    let rules = read("deploy/alerts/sigillr.rules.yaml");
    let shipped = shipped_ids(&[&service, &release], &rules);
    let id = "sigillr-moderation/ReportsLeftOpen";
    assert!(shipped.contains(id), "{shipped:#?}");
    let ids = table_ids(&read(GUIDE)).unwrap_or_else(|e| panic!("{GUIDE}: {e}"));
    assert!(ids.iter().any(|i| i == id), "{GUIDE} does not list {id}");
}

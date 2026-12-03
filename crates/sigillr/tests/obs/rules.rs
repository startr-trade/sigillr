//! Parses a Prometheus alerting rules file (FTR-007 T2).

use std::path::Path;

use serde::Deserialize;

/// One alerting rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertRule {
    pub group: String,
    pub alert: String,
    pub expr: String,
}

#[derive(Deserialize)]
struct File {
    groups: Vec<Group>,
}

#[derive(Deserialize)]
struct Group {
    name: String,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
struct Rule {
    alert: Option<String>,
    record: Option<String>,
    expr: String,
}

/// Every alert in `path`, in file order. A recording rule is an error naming it: the check only
/// proves alerts, and a recording rule would make a metric of its own.
pub fn load_rules(path: &Path) -> Result<Vec<AlertRule>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_rules(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_rules(text: &str) -> Result<Vec<AlertRule>, String> {
    let file: File = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for g in file.groups {
        for r in g.rules {
            match (r.alert, r.record) {
                (_, Some(record)) => {
                    return Err(format!(
                        "group {}: recording rule `{record}` is not supported by the check",
                        g.name
                    ));
                }
                (Some(alert), None) => out.push(AlertRule {
                    group: g.name.clone(),
                    alert,
                    expr: r.expr,
                }),
                (None, None) => {
                    return Err(format!(
                        "group {}: a rule has neither alert nor record",
                        g.name
                    ));
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_load_shipped_file() {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/alerts/sigillr.rules.yaml");
        let r = load_rules(&p).expect("loads");
        let names: Vec<(&str, &str)> = r
            .iter()
            .map(|r| (r.group.as_str(), r.alert.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("sigillr-second-factor", "KmsErrors"),
                ("sigillr-revocation", "CaStatusUnknown"),
                ("sigillr-revocation", "CaHoldsSurge"),
                ("sigillr-audit", "SigillrAuditBacklog"),
                ("sigillr-capacity", "SigillrLookupSlow"),
                ("sigillr-capacity", "SigillrTokenSlow"),
                ("sigillr-capacity", "SigillrServerErrors"),
                ("sigillr-capacity", "SigillrRegistryCommitSlow"),
                ("sigillr-capacity", "SigillrRegistryWriterBusy"),
                ("sigillr-capacity", "SigillrDbPoolWaiting"),
                ("sigillr-capacity", "SigillrSlowHashSaturated"),
                ("sigillr-registry", "RegistryNotVerified"),
                ("sigillr-registry", "RegistryRehashStale"),
                ("sigillr-registry", "RegistryPackStale"),
                ("sigillr-disable", "DisableOverdue"),
                ("sigillr-lifecycle", "ReservedNamesNearLimit"),
                ("sigillr-moderation", "ReportsLeftOpen"),
            ]
        );
        assert_eq!(r[1].expr, "sigillr_ca_status_unknown_keys > 0");
    }

    #[test]
    fn rules_refuse_recording_rule() {
        let e = parse_rules(
            "groups:\n  - name: g\n    rules:\n      - record: job:x:rate5m\n        expr: rate(x[5m])\n",
        )
        .expect_err("refused");
        assert!(e.contains("job:x:rate5m"), "{e}");
    }
}

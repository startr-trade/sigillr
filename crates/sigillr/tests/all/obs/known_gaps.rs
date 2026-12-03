//! `deploy/observability/known-gaps.yaml` (FTR-007 T3): the metrics the dashboards or alert rules
//! read that no code records yet, each with the item that closes it.

use std::path::Path;

use serde::Deserialize;

/// Why a metric is a known gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GapKind {
    /// No instrument defines the metric yet, so it has no series.
    Missing,
    /// The instrument exists (and is primed to 0) but no code calls its recorder.
    Uncalled,
}

/// One known gap.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Gap {
    /// The Prometheus name.
    pub metric: String,
    /// The `impl Metrics` recorder; required for `uncalled`.
    #[serde(default)]
    pub recorder: Option<String>,
    pub kind: GapKind,
    /// The item whose task removes the entry.
    pub closed_by: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    gaps: Vec<Gap>,
}

/// The entries of `path`.
pub fn load_known_gaps(path: &Path) -> Result<Vec<Gap>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse_known_gaps(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_known_gaps(text: &str) -> Result<Vec<Gap>, String> {
    let file: File = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
    for g in &file.gaps {
        if g.kind == GapKind::Uncalled && g.recorder.is_none() {
            return Err(format!("{}: kind uncalled needs a recorder", g.metric));
        }
        if g.closed_by.trim().is_empty() {
            return Err(format!("{}: closed_by names no item", g.metric));
        }
    }
    Ok(file.gaps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_gaps_load_shipped_file() {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/observability/known-gaps.yaml");
        load_known_gaps(&p).expect("the shipped file loads");
        let g = parse_known_gaps(
            "gaps:\n  - metric: m\n    recorder: r\n    kind: uncalled\n    closed_by: FEAT-1\n  - metric: n\n    kind: missing\n    closed_by: FEAT-2\n",
        )
        .unwrap();
        assert_eq!(g.len(), 2);
        assert_eq!(g[1].kind, GapKind::Missing);
        assert!(
            parse_known_gaps("gaps:\n  - metric: m\n    kind: uncalled\n    closed_by: F\n")
                .is_err()
        );
    }
}

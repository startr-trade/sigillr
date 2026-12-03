//! The roadmap (DOC-007): the Released list holds every notes page, newest first; each version
//! still to ship has a `State:` line and a short list per reader; GPG is named as not planned with
//! FTR-018 as a bare code. Each check runs once on a fixture string that carries its fault. No
//! network.

use std::collections::BTreeSet;

use sigillr_archtest::{read, repo_root};

const ROADMAP: &str = "docs/guide/roadmap.md";

/// The readers a version's lists are for, as their headings name them.
const READERS: [&str; 3] = ["person", "maintainer", "operator"];

/// The most words in one reader's list.
const LIST_LIMIT: usize = 40;

type Version = (u64, u64, u64);

fn parse_version(s: &str) -> Option<Version> {
    let mut parts = s.split('.');
    let v = (
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(v)
}

fn show(v: Version) -> String {
    format!("{}.{}.{}", v.0, v.1, v.2)
}

/// Every version with a notes page `docs/guide/releases/v<version>.md`.
fn notes_versions() -> BTreeSet<Version> {
    std::fs::read_dir(repo_root().join("docs/guide/releases"))
        .expect("the release notes folder")
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            parse_version(name.strip_prefix('v')?.strip_suffix(".md")?)
        })
        .collect()
}

/// The body of the first `## <prefix>…` section, up to the next `## `.
fn section<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let marker = format!("\n## {prefix}");
    let at = text.find(&marker)? + 1;
    let body = &text[at..];
    let body = &body[body.find('\n').map_or(body.len(), |i| i + 1)..];
    Some(&body[..body.find("\n## ").map_or(body.len(), |i| i + 1)])
}

fn count_words(text: &str) -> usize {
    text.split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
}

/// What is wrong with the Released list: its entries link `releases/v<version>.md` for exactly
/// the notes pages, newest first.
fn released_problems(roadmap: &str, notes: &BTreeSet<Version>) -> Vec<String> {
    let Some(list) = section(roadmap, "Released") else {
        return vec!["the roadmap has no `## Released` section".to_owned()];
    };
    let found: Vec<String> = list
        .lines()
        .filter(|l| l.starts_with("- "))
        .filter_map(|l| {
            let t = l.split("](").nth(1)?;
            Some(t[..t.find(')')?].to_owned())
        })
        .collect();
    let want: Vec<String> = notes
        .iter()
        .rev()
        .map(|v| format!("releases/v{}.md", show(*v)))
        .collect();
    if found == want {
        Vec::new()
    } else {
        vec![format!("the Released list is {found:?}, not {want:?}")]
    }
}

/// DOC-007 R-3: the roadmap's Released list links every notes page, newest first.
#[test]
fn roadmap_released_list_holds_every_notes_page() {
    let notes: BTreeSet<Version> = [(0, 1, 0), (0, 1, 1), (0, 2, 0)].into();
    let fault = "# Roadmap\n\n## Released\n\n- [v0.1.1](releases/v0.1.1.md)\n- [v0.1.0](releases/v0.1.0.md)\n\n## Not planned\n";
    assert!(
        !released_problems(fault, &notes).is_empty(),
        "a list missing v0.2.0 passes"
    );
    let good = "# Roadmap\n\n## Released\n\n- [v0.2.0](releases/v0.2.0.md)\n- [v0.1.1](releases/v0.1.1.md)\n- [v0.1.0](releases/v0.1.0.md)\n";
    assert_eq!(released_problems(good, &notes), Vec::<String>::new());

    let found = released_problems(&read(ROADMAP), &notes_versions());
    assert!(found.is_empty(), "{found:#?}");
}

/// The `### v<version>` sections of the roadmap, as (version, body).
fn version_sections(roadmap: &str) -> Vec<(Version, &str)> {
    let mut out = Vec::new();
    for part in roadmap.split("\n### v").skip(1) {
        let (head, body) = part.split_once('\n').unwrap_or((part, ""));
        // The section ends at the next `##` or `###` heading; `####` reader headings stay inside.
        let end = body
            .match_indices('\n')
            .map(|(i, _)| i + 1)
            .find(|&i| {
                let rest = &body[i..];
                rest.starts_with("## ") || rest.starts_with("### ")
            })
            .unwrap_or(body.len());
        if let Some(v) = parse_version(head.trim()) {
            out.push((v, &body[..end]));
        }
    }
    out
}

/// The list under each reader's heading in a version section, by reader: the `- ` lines that
/// follow a heading or bold line naming the reader.
fn reader_lists(body: &str) -> Vec<(&'static str, String)> {
    let lines: Vec<&str> = body.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        let label = t.starts_with('#') || (t.starts_with("**") && t.ends_with("**"));
        if !label {
            continue;
        }
        let lower = t.to_lowercase();
        let Some(reader) = READERS.iter().find(|r| lower.contains(*r)) else {
            continue;
        };
        let list: Vec<&str> = lines[i + 1..]
            .iter()
            .skip_while(|l| l.trim().is_empty())
            .take_while(|l| l.starts_with("- ") || l.starts_with("  "))
            .copied()
            .collect();
        out.push((*reader, list.join("\n")));
    }
    out
}

/// What is wrong with the version sections: each says `State: released` exactly when its notes
/// page exists, else `State: planned`; a planned one has a list per reader of at most 40 words;
/// each version in `planned` has a section; and no heading says next, now or last.
fn versions_problems(
    roadmap: &str,
    notes: &BTreeSet<Version>,
    planned: &BTreeSet<Version>,
) -> Vec<String> {
    let mut out = Vec::new();
    for line in roadmap.lines().filter(|l| l.starts_with('#')) {
        let lower = line.to_lowercase();
        for word in ["next", "now", "last"] {
            if lower
                .split(|c: char| !c.is_alphanumeric())
                .any(|w| w == word)
            {
                out.push(format!("a heading says `{word}`: {line}"));
            }
        }
    }
    let sections = version_sections(roadmap);
    if sections.is_empty() {
        out.push("the roadmap has no `### v<version>` section".to_owned());
    }
    let have: BTreeSet<Version> = sections.iter().map(|(v, _)| *v).collect();
    for v in planned.difference(&have) {
        out.push(format!(
            "no `### v{}` section for a planned release",
            show(*v)
        ));
    }
    for (v, body) in sections {
        let name = format!("v{}", show(v));
        let state = if notes.contains(&v) {
            "released"
        } else {
            "planned"
        };
        if !body.lines().any(|l| l.trim() == format!("State: {state}")) {
            out.push(format!("{name} lacks `State: {state}`"));
        }
        if state == "released" {
            continue;
        }
        let lists = reader_lists(body);
        for reader in READERS {
            match lists.iter().find(|(r, _)| *r == reader) {
                None => out.push(format!("{name} has no list for the {reader}")),
                Some((_, list)) => {
                    let n = count_words(list);
                    if n == 0 || n > LIST_LIMIT {
                        out.push(format!(
                            "{name}: the {reader}'s list has {n} words, not 1 to {LIST_LIMIT}"
                        ));
                    }
                }
            }
        }
    }
    out
}

/// The versions the milestones fixture marks planned (`v<version> planned`).
fn planned_versions() -> BTreeSet<Version> {
    let v: serde_json::Value = serde_json::from_str(&read(
        "crates/sigillr-archtest/tests/all/fixtures/milestones.json",
    ))
    .expect("milestones.json is JSON");
    v.as_array()
        .expect("a list")
        .iter()
        .filter_map(|m| m["releases"].as_array())
        .flatten()
        .filter_map(|r| {
            let (v, state) = r.as_str()?.split_once(' ')?;
            (state == "planned").then_some(())?;
            parse_version(v.strip_prefix('v')?)
        })
        .collect()
}

/// DOC-007 R-4: each version still to ship has a `### v<version>` section with its `State:` line
/// and a Person, Maintainer and Operator list of at most 40 words each; no heading says next, now
/// or last.
#[test]
fn roadmap_next_release_has_a_list_per_reader() {
    let notes: BTreeSet<Version> = [(0, 2, 0)].into();
    let planned: BTreeSet<Version> = [(0, 2, 1)].into();
    let good = "# Roadmap\n\n## Versions to ship\n\n### v0.2.1\n\nState: planned\n\n#### For a person\n\n- Bind an SSH key.\n\n#### For a maintainer\n\n- Look keys up.\n\n#### For an operator\n\n- Run it on arm64.\n";
    assert_eq!(
        versions_problems(good, &notes, &planned),
        Vec::<String>::new()
    );
    let fault = good.replace("#### For an operator\n\n- Run it on arm64.\n", "");
    assert!(
        versions_problems(&fault, &notes, &planned)
            .iter()
            .any(|p| p.contains("operator")),
        "a planned version without the operator's list passes"
    );
    let fault = good.replace("## Versions to ship", "## Next release");
    assert!(
        !versions_problems(&fault, &notes, &planned).is_empty(),
        "a heading saying next passes"
    );

    // A release the milestones fixture marks planned (v0.3.0 holds the parked items) needs its own
    // section (DOC-008 R-4).
    let two_planned: BTreeSet<Version> = [(0, 2, 1), (0, 3, 0)].into();
    assert!(
        versions_problems(good, &notes, &two_planned)
            .iter()
            .any(|p| p.contains("no `### v0.3.0` section")),
        "a roadmap without its v0.3.0 section passes"
    );

    let found = versions_problems(&read(ROADMAP), &notes_versions(), &planned_versions());
    assert!(found.is_empty(), "{found:#?}");
}

/// What is wrong with the Not planned section: it names GPG and FTR-018, the code bare (no link).
fn not_planned_problems(roadmap: &str) -> Vec<String> {
    let Some(body) = section(roadmap, "Not planned") else {
        return vec!["the roadmap has no `## Not planned` section".to_owned()];
    };
    let mut out = Vec::new();
    if !body.contains("GPG") {
        out.push("Not planned does not name GPG".to_owned());
    }
    if !body.contains("FTR-018") {
        out.push("Not planned does not name FTR-018".to_owned());
    }
    if body.contains("[FTR-018]") || roadmap.contains("/p/sigillr/") {
        out.push("FTR-018 is a link, not a bare code".to_owned());
    }
    out
}

/// DOC-007 R-4: the roadmap names GPG key binding as not planned and names FTR-018 as a bare code.
#[test]
fn roadmap_names_gpg_as_not_planned_and_names_ftr_018() {
    let good = "# Roadmap\n\n## Not planned\n\n- GPG keys, until an OpenPGP library passes the dependency check (FTR-018).\n";
    assert_eq!(not_planned_problems(good), Vec::<String>::new());
    let fault = good.replace("(FTR-018)", "([FTR-018](/p/sigillr/feature/FTR-018))");
    assert!(
        !not_planned_problems(&fault).is_empty(),
        "a board link to FTR-018 passes"
    );

    let found = not_planned_problems(&read(ROADMAP));
    assert!(found.is_empty(), "{found:#?}");
}

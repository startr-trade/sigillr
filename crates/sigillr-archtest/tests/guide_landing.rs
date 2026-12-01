//! The guide's landing page and diagrams (DOC-004): the landing page is short and has three doors,
//! five diagrams sit on the pages they explain, every diagram is plain SVG coloured by the theme,
//! the summary is grouped into parts, and the comparison table has a row for Sigillr. No network.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use sigillr_archtest::{read, repo_root};

const GUIDE: &str = "docs/guide";

/// The diagram files and the one page that includes each (the landing page holds `overview`;
/// DOC-007 adds the SSH binding flow and what changed in the release).
const PLACEMENT: [(&str, &str); 8] = [
    ("overview", "introduction.md"),
    ("registration", "registering.md"),
    ("public-private", "threat-model.md"),
    ("answer-proves", "threat-model.md"),
    ("lookup", "looking-up-keys.md"),
    ("deployment", "running.md"),
    ("bind-ssh-key", "keys.md"),
    ("what-changed", "roadmap.md"),
];

/// The pictures DOC-007 adds or redraws, each on the page it explains (R-6).
const NEW_PICTURES: [(&str, &str); 4] = [
    ("overview", "introduction.md"),
    ("deployment", "running.md"),
    ("bind-ssh-key", "keys.md"),
    ("what-changed", "roadmap.md"),
];

/// Words naming what the released version does not do yet (as whole words, in lower case): the
/// `words` of `fixtures/unreleased-features.json` (DOC-007; `ssh` left it when SSH keys shipped).
fn unreleased() -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(&read(
        "crates/sigillr-archtest/tests/fixtures/unreleased-features.json",
    ))
    .expect("unreleased-features.json is JSON");
    v["words"]
        .as_array()
        .expect("`words` is a list")
        .iter()
        .map(|w| w.as_str().expect("a word").to_lowercase())
        .collect()
}

fn diagram_files() -> Vec<(String, String)> {
    let dir = repo_root().join(GUIDE).join("diagrams");
    let mut out: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "svg"))
        .map(|p| {
            let bytes = std::fs::read(&p).expect("diagram is readable");
            let text = String::from_utf8(bytes).expect("diagram is UTF-8");
            (p.file_name().unwrap().to_string_lossy().into_owned(), text)
        })
        .collect();
    out.sort();
    out
}

/// A page's text with fenced code blocks left out.
fn without_fences(text: &str) -> String {
    let mut in_fence = false;
    let mut out = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn words_of(text: &str) -> BTreeSet<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The unreleased feature names, `did:web` and email-like or image text found in `text`.
fn problems(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let words = words_of(text);
    for w in unreleased() {
        if words.contains(&w) {
            found.push(w);
        }
    }
    let lower = text.to_lowercase();
    for s in ["did:web", "nip-05", ".png", ".jpg"] {
        if lower.contains(s) {
            found.push(s.to_owned());
        }
    }
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    if (1..b.len().saturating_sub(1)).any(|i| b[i] == b'@' && word(b[i - 1]) && word(b[i + 1])) {
        found.push("an email address".to_owned());
    }
    found
}

fn md_files(dir: &Path, root: &Path, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("guide folder is readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            md_files(&path, root, out);
        } else if path.extension().is_some_and(|e| e == "md") {
            let rel: PathBuf = path.strip_prefix(root).unwrap().to_path_buf();
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// `](target)` link targets in a text.
fn link_targets(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("](") {
        let after = &rest[i + 2..];
        let end = after.find(')').unwrap_or(after.len());
        out.push(after[..end].to_owned());
        rest = &after[end..];
    }
    out
}

/// DOC-004 R-2: each diagram is plain SVG with a title and a description, and nothing that runs
/// or fetches.
#[test]
fn diagram_files_are_plain_svg_with_title_and_description() {
    let files = diagram_files();
    assert!(files.len() >= 6, "the guide has its six diagram files");
    for (name, text) in files {
        assert!(text.starts_with("<svg"), "{name} starts with <svg");
        for needle in ["viewBox=", "role=\"img\"", "<title"] {
            assert!(text.contains(needle), "{name} has {needle}");
        }
        let desc = text
            .split("<desc")
            .nth(1)
            .and_then(|d| d.split_once('>'))
            .and_then(|(_, d)| d.split("</desc>").next())
            .unwrap_or_else(|| panic!("{name} has a <desc>"));
        assert!(
            desc.chars().count() >= 40,
            "{name}: the description is at least 40 characters"
        );
        assert!(
            !text.lines().any(|l| l.trim().is_empty()),
            "{name} has no blank line (it ends a raw HTML block)"
        );
        for banned in ["<script", "<style", "<image", "href=", "http"] {
            assert!(!text.contains(banned), "{name} holds {banned}");
        }
    }
}

/// DOC-004 R-3: no colour literal in a diagram; every class it uses is defined in the stylesheet,
/// and the theme variables exist for the light and the coal theme.
#[test]
fn diagram_colours_come_from_theme_classes() {
    let css = read("docs/guide/theme/brand.css");
    for (name, text) in diagram_files() {
        for banned in ["fill=\"#", "stroke=\"#", "rgb(", "style="] {
            assert!(!text.contains(banned), "{name} holds {banned}");
        }
        let mut rest = text.as_str();
        while let Some(i) = rest.find("class=\"") {
            let after = &rest[i + 7..];
            let end = after.find('"').expect("class attribute closes");
            for token in after[..end].split_whitespace() {
                assert!(
                    css.contains(&format!(".{token}")),
                    "{name}: class {token} is not defined in brand.css"
                );
            }
            rest = &after[end..];
        }
    }
    let blocks: Vec<&str> = css.split('}').collect();
    for var in [
        "--d-box-fill",
        "--d-box-stroke",
        "--d-text",
        "--d-public-fill",
        "--d-public-stroke",
        "--d-arrow",
    ] {
        let defined_in = |theme: &[&str]| {
            blocks.iter().any(|b| {
                b.split_once('{').is_some_and(|(sel, body)| {
                    theme.iter().any(|t| sel.contains(t)) && body.contains(&format!("{var}:"))
                })
            })
        };
        assert!(
            defined_in(&["html.light", ":root"]),
            "{var} for the light theme"
        );
        assert!(defined_in(&["html.coal"]), "{var} for the coal theme");
    }
}

fn landing() -> String {
    read("docs/guide/introduction.md")
}

/// The landing page's text without the title, the brand block, the figure and code fences.
fn landing_words() -> usize {
    let text = without_fences(&landing());
    let mut in_brand = false;
    let mut count = 0;
    for line in text.lines() {
        if line.contains("brand-lockup") {
            in_brand = true;
        }
        let skip = in_brand
            || line.starts_with("# ")
            || line.contains("{{#include")
            || line.starts_with("<figure")
            || line.starts_with("</figure");
        if in_brand && line.trim() == "</div>" {
            in_brand = false;
        }
        if !skip {
            count += line.split_whitespace().count();
        }
    }
    count
}

/// DOC-004 R-1: one sentence, one diagram and three doors.
#[test]
fn landing_page_has_sentence_diagram_and_three_doors() {
    let text = landing();
    let after_title = text.split_once("\n# ").map_or(text.as_str(), |(_, t)| t);
    assert!(
        after_title
            .lines()
            .any(|l| l.starts_with("**") && l.ends_with("**")),
        "a bold sentence under the title"
    );
    assert_eq!(
        text.matches("{{#include diagrams/overview.svg}}").count(),
        1,
        "exactly one overview diagram"
    );
    let doors = text
        .split_once("## Pick your door")
        .expect("a `Pick your door` heading")
        .1;
    let items: Vec<&str> = doors.lines().filter(|l| l.starts_with("- ")).collect();
    let starts = [
        "- **I want an identity.**",
        "- **I maintain a project.**",
        "- **I run servers.**",
    ];
    assert_eq!(items.len(), 3, "three doors");
    let later = [
        "register-in-five-minutes.md",
        "use-sigillr-in-your-project.md",
    ];
    let titles = ["Register in five minutes", "Use Sigillr in your project"];
    for (i, start) in starts.iter().enumerate() {
        let item = items[i];
        assert!(item.starts_with(start), "door {i} starts with {start}");
        let targets = link_targets(item);
        if targets.is_empty() {
            // Until the page of another item exists, its door names the page without a link.
            assert!(
                i < 2
                    && item.contains(titles[i])
                    && !repo_root().join(GUIDE).join(later[i]).exists(),
                "door {i} has a link"
            );
        }
        for t in targets {
            let exists = repo_root().join(GUIDE).join(&t).exists();
            assert!(
                exists || later.contains(&t.as_str()),
                "door {i} links {t}, which does not exist"
            );
        }
    }
}

/// DOC-004 R-1.
#[test]
fn landing_page_is_at_most_250_words() {
    let n = landing_words();
    assert!(n <= 250, "the landing page has {n} words");
}

/// DOC-004 R-4: the summary has parts, the reference pages sit under Operate, and every page of
/// the guide is listed once.
#[test]
fn summary_has_operate_part_and_lists_every_page_once() {
    let summary = read("docs/guide/SUMMARY.md");
    let operate = summary
        .lines()
        .position(|l| l.trim() == "# Operate")
        .expect("an `# Operate` part");
    let lines: Vec<&str> = summary.lines().collect();
    for page in [
        "running.md",
        "configuration.md",
        "auditing.md",
        "backup-and-restore.md",
        "observability-check.md",
    ] {
        let at = lines
            .iter()
            .position(|l| l.contains(&format!("({page})")))
            .unwrap_or_else(|| panic!("{page} is in the summary"));
        assert!(at > operate, "{page} sits under Operate");
        let next_part = lines[operate + 1..]
            .iter()
            .position(|l| l.starts_with("# "))
            .map_or(lines.len(), |i| operate + 1 + i);
        assert!(
            at < next_part,
            "{page} sits inside the Operate part, not a later one"
        );
    }
    let root = repo_root().join(GUIDE);
    let mut files = Vec::new();
    md_files(&root, &root, &mut files);
    let targets = link_targets(&summary);
    for f in files.iter().filter(|f| f.as_str() != "SUMMARY.md") {
        let n = targets.iter().filter(|t| *t == f).count();
        assert_eq!(n, 1, "{f} is listed {n} times in the summary");
    }
    for t in &targets {
        assert!(
            files.contains(t),
            "the summary links {t}, which does not exist"
        );
    }
}

/// DOC-004 R-5: a row for Sigillr with a link, a date and released facts only.
#[test]
fn comparison_has_a_sigillr_row_with_released_facts_only() {
    let text = read("docs/guide/comparison.md");
    let row = text
        .lines()
        .find(|l| l.starts_with("| Sigillr (this guide)"))
        .expect("a row for `Sigillr (this guide)`");
    assert!(row.contains("https://"), "the row has a link");
    let has_date = row.as_bytes().windows(10).any(|w| {
        w.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
    });
    assert!(has_date, "the row has a YYYY-MM-DD date");
    let found = problems(row);
    assert!(
        found.is_empty(),
        "the row names unreleased things: {found:?}"
    );
}

/// DOC-004 R-2: each of the five diagrams is included by exactly the page named, and exists.
#[test]
fn five_diagrams_sit_on_their_pages() {
    for (name, page) in PLACEMENT.iter().filter(|(n, _)| *n != "overview") {
        assert!(
            repo_root()
                .join(GUIDE)
                .join("diagrams")
                .join(format!("{name}.svg"))
                .exists(),
            "diagrams/{name}.svg exists"
        );
        let include = format!("{{{{#include diagrams/{name}.svg}}}}");
        for (_, other) in PLACEMENT.iter().filter(|(n, _)| n == name) {
            assert_eq!(*other, *page);
        }
        let n = read(&format!("{GUIDE}/{page}")).matches(&include).count();
        assert_eq!(n, 1, "{page} includes {name} once");
        let mut files = Vec::new();
        let root = repo_root().join(GUIDE);
        md_files(&root, &root, &mut files);
        let elsewhere = files
            .iter()
            .filter(|f| f.as_str() != *page)
            .filter(|f| read(&format!("{GUIDE}/{f}")).contains(&include))
            .count();
        assert_eq!(elsewhere, 0, "only {page} includes {name}");
    }
}

/// DOC-004 R-6: the landing page, the diagrams and the new comparison row name nothing unreleased
/// and carry no personal data.
#[test]
fn landing_and_diagrams_name_no_unreleased_feature_and_no_personal_data() {
    let mut texts = vec![("introduction.md".to_owned(), without_fences(&landing()))];
    for (name, text) in diagram_files() {
        texts.push((name, text));
    }
    for (name, text) in texts {
        let found = problems(&text);
        assert!(
            found.is_empty(),
            "{name} names unreleased things or personal data: {found:?}"
        );
    }
}

/// DOC-004 R-7: the Docs workflow checks, after the build, that each built page with a diagram
/// holds an inline svg, and fails if one does not.
#[test]
fn docs_workflow_checks_that_built_pages_hold_their_diagrams() {
    let wf = read(".github/workflows/docs.yml");
    let build = wf
        .find("mdbook build")
        .expect("the workflow builds the guide");
    let after = &wf[build..];
    let check = after
        .find("<svg")
        .expect("a step greps the built pages for <svg");
    let step = &after[..check + 200.min(after.len() - check)];
    for page in [
        "introduction",
        "registering",
        "threat-model",
        "looking-up-keys",
        "running",
        "keys",
        "roadmap",
    ] {
        assert!(after.contains(page), "the check names the page {page}");
    }
    assert!(step.contains("grep"), "the check uses grep");
    assert!(after.contains("exit 1"), "the check fails the job");
}

/// What is wrong with a picture's place: the page includes it once, inside a
/// `<figure class="diagram">`, and the flow on the keys page and the roadmap's picture come before
/// the parts they explain (the keys page's first `##` heading, the roadmap's first `### v`).
fn picture_problems(name: &str, page: &str, text: &str) -> Vec<String> {
    let include = format!("{{{{#include diagrams/{name}.svg}}}}");
    let lines: Vec<&str> = text.lines().collect();
    let at: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains(&include))
        .collect();
    if at.len() != 1 {
        return vec![format!(
            "{page} includes {name} {} times, not once",
            at.len()
        )];
    }
    let at = at[0];
    let mut out = Vec::new();
    let opened = lines[..at]
        .iter()
        .rev()
        .find(|l| l.contains("<figure") || l.contains("</figure"));
    if !opened.is_some_and(|l| l.contains("<figure class=\"diagram\"")) {
        out.push(format!(
            "{page}: {name} is not inside <figure class=\"diagram\">"
        ));
    }
    let before = |marker: &str| {
        lines
            .iter()
            .position(|l| l.starts_with(marker))
            .is_none_or(|h| at < h)
    };
    if name == "bind-ssh-key" && !before("## ") {
        out.push(format!("{page}: {name} is not at the page's start"));
    }
    if name == "what-changed" && !before("### v") {
        out.push(format!("{page}: {name} is not above the version sections"));
    }
    out
}

/// DOC-007 R-6: the four new or redrawn pictures exist and each sits on the page it explains, in a
/// diagram figure, the SSH flow at the start of the keys page and the roadmap's picture above its
/// version sections.
#[test]
fn new_pictures_sit_on_their_pages() {
    let fault = "# Adding SSH signing keys\n\n## Steps\n\n<figure class=\"diagram\">\n{{#include diagrams/bind-ssh-key.svg}}\n</figure>\n";
    let found = picture_problems("bind-ssh-key", "keys.md", fault);
    assert!(
        found.iter().any(|p| p.contains("start")),
        "a flow under the first heading passes: {found:?}"
    );

    let mut bad = Vec::new();
    for (name, page) in NEW_PICTURES {
        assert!(
            PLACEMENT.contains(&(name, page)),
            "{name} is placed on {page} in PLACEMENT"
        );
        if !repo_root()
            .join(GUIDE)
            .join("diagrams")
            .join(format!("{name}.svg"))
            .exists()
        {
            bad.push(format!("diagrams/{name}.svg does not exist"));
            continue;
        }
        bad.extend(picture_problems(
            name,
            page,
            &read(&format!("{GUIDE}/{page}")),
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

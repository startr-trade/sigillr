//! The guide's landing page and diagrams (DOC-004): the landing page is short and has three doors,
//! five diagrams sit on the pages they explain, every diagram is plain SVG coloured by the theme,
//! the summary is grouped into parts, and the comparison table has a row for Sigillr. No network.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use sigillr_archtest::{read, repo_root};

const GUIDE: &str = "docs/guide";

/// Words naming what the released version does not do yet (as whole words, in lower case): the
/// `words` of `fixtures/unreleased-features.json` (DOC-007; `ssh` left it when SSH keys shipped).
fn unreleased() -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(&read(
        "crates/sigillr-archtest/tests/all/fixtures/unreleased-features.json",
    ))
    .expect("unreleased-features.json is JSON");
    v["words"]
        .as_array()
        .expect("`words` is a list")
        .iter()
        .map(|w| {
            // A word is a string, or `{ "term": <word>, "item": <code> }` (DOC-008).
            let w = w.get("term").unwrap_or(w);
            w.as_str().expect("a word").to_lowercase()
        })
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

/// The unreleased feature names (the fixture's) and email-like or image text found in `text`;
/// `did:web` and `nip-05` shipped in v0.2.2 and are no longer refused (DOC-008).
fn problems(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let words = words_of(text);
    for w in unreleased() {
        if words.contains(&w) {
            found.push(w);
        }
    }
    let lower = text.to_lowercase();
    for s in [".png", ".jpg"] {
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

/// `text` without its `<video>` element: the embedded quickstart recording (DOC-005 R-3), whose
/// markup, poster file name and fallback line are neither prose nor a photo.
fn without_video(text: &str) -> String {
    let mut out = String::new();
    let mut in_video = false;
    for line in text.lines() {
        if line.trim_start().starts_with("<video") {
            in_video = true;
        }
        if !in_video {
            out.push_str(line);
            out.push('\n');
        }
        if in_video && line.trim() == "</video>" {
            in_video = false;
        }
    }
    out
}

/// The landing page's text without the title, the brand block, the figure and code fences.
fn landing_words() -> usize {
    let text = without_video(&without_fences(&landing()));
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

/// DOC-004 R-6: the landing page, the diagrams and the new comparison row name nothing unreleased
/// and carry no personal data.
#[test]
fn landing_and_diagrams_name_no_unreleased_feature_and_no_personal_data() {
    let mut texts = vec![(
        "introduction.md".to_owned(),
        without_video(&without_fences(&landing())),
    )];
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

/// The diagram names a page includes, one per `{{#include diagrams/<name>.svg}}` line.
fn included_diagrams(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            let rest = l.split("{{#include diagrams/").nth(1)?;
            Some(rest.split(".svg}}").next()?.to_owned())
        })
        .collect()
}

/// Every guide page outside `releases/`, as (path below the guide, text).
fn guide_pages() -> Vec<(String, String)> {
    let root = repo_root().join(GUIDE);
    let mut files = Vec::new();
    md_files(&root, &root, &mut files);
    files
        .into_iter()
        .filter(|f| !f.starts_with("releases/"))
        .map(|f| {
            let text = read(&format!("{GUIDE}/{f}"));
            (f, text)
        })
        .collect()
}

/// What is wrong with the pictures' places: every diagram file is included by exactly one page,
/// once, inside a diagram figure; no page includes a diagram that does not exist. The page of a
/// picture is read from the includes, not from a table (DOC-008 R-6).
fn placement_problems(files: &[String], pages: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for name in files {
        let on: Vec<&(String, String)> = pages
            .iter()
            .filter(|(_, t)| included_diagrams(t).contains(name))
            .collect();
        match on.as_slice() {
            [] => out.push(format!("{name} is included by no page")),
            [(page, text)] => out.extend(picture_problems(name, page, text)),
            many => out.push(format!(
                "{name} is included by {} pages: {:?}",
                many.len(),
                many.iter().map(|(p, _)| p.as_str()).collect::<Vec<_>>()
            )),
        }
    }
    for (page, text) in pages {
        for name in included_diagrams(text) {
            if !files.contains(&name) {
                out.push(format!(
                    "{page} includes diagrams/{name}.svg, which does not exist"
                ));
            }
        }
    }
    out
}

fn diagram_names() -> Vec<String> {
    diagram_files()
        .into_iter()
        .map(|(f, _)| f.trim_end_matches(".svg").to_owned())
        .collect()
}

/// DOC-008 R-6: every file in `diagrams/` is included by exactly one guide page, read from the
/// pages' includes.
#[test]
fn every_diagram_sits_on_one_page() {
    let page = |t: &str| ("a.md".to_owned(), t.to_owned());
    let fig = "<figure class=\"diagram\">\n{{#include diagrams/x.svg}}\n</figure>\n";
    let files = vec!["x".to_owned()];
    assert_eq!(
        placement_problems(&files, &[page(fig)]),
        Vec::<String>::new()
    );
    assert!(
        !placement_problems(&files, &[page("# A\n")]).is_empty(),
        "a diagram no page includes passes"
    );
    let two = [page(fig), ("b.md".to_owned(), fig.to_owned())];
    assert!(
        placement_problems(&files, &two)
            .iter()
            .any(|p| p.contains("2 pages")),
        "a diagram on two pages passes"
    );
    let bare = "{{#include diagrams/x.svg}}\n";
    assert!(
        !placement_problems(&files, &[page(bare)]).is_empty(),
        "a diagram outside a figure passes"
    );
    let twice = format!("{fig}\n{fig}");
    assert!(
        !placement_problems(&files, &[page(&twice)]).is_empty(),
        "a diagram included twice on a page passes"
    );
    assert!(
        !placement_problems(&[], &[page(fig)]).is_empty(),
        "an include of a missing diagram passes"
    );
    let keys = "## Steps\n\n<figure class=\"diagram\">\n{{#include diagrams/bind-ssh-key.svg}}\n</figure>\n";
    assert!(
        placement_problems(&["bind-ssh-key".to_owned()], &[page(keys)])
            .iter()
            .any(|p| p.contains("start")),
        "the SSH flow under the first heading passes"
    );

    let found = placement_problems(&diagram_names(), &guide_pages());
    assert!(found.is_empty(), "{found:#?}");
}

/// The entries of `fixtures/release-pages.json` (DOC-008 T1 writes it): one per visible item of
/// the release. Without the file the list is empty and T1's own check names the gap.
fn release_pages() -> Vec<serde_json::Value> {
    let path = repo_root().join("crates/sigillr-archtest/tests/all/fixtures/release-pages.json");
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let v: serde_json::Value = serde_json::from_str(&text).expect("release-pages.json is JSON");
    v.as_array().expect("a list of entries").clone()
}

/// What is wrong with the entries' pictures: an entry that names a picture has the file, and its
/// page includes it; an entry without one gives a reason.
fn new_idea_problems(
    entries: &[serde_json::Value],
    files: &[String],
    pages: &[(String, String)],
) -> Vec<String> {
    let mut out = Vec::new();
    for e in entries {
        let item = e["item"].as_str().unwrap_or("?");
        match e["picture"].as_str() {
            Some(pic) => {
                let name = pic.trim_end_matches(".svg");
                let page = e["page"].as_str().unwrap_or_default();
                if !files.iter().any(|f| f == name) {
                    out.push(format!("{item}: diagrams/{pic} does not exist"));
                }
                let on_page = pages
                    .iter()
                    .find(|(p, _)| p == page)
                    .is_some_and(|(_, t)| included_diagrams(t).iter().any(|n| n == name));
                if !on_page {
                    out.push(format!("{item}: {page} does not include {pic}"));
                }
            }
            None => {
                if e["reason"].as_str().is_none_or(|r| r.trim().is_empty()) {
                    out.push(format!("{item} has neither a picture nor a reason"));
                }
            }
        }
    }
    out
}

/// DOC-008 R-6: each visible item of the release has a picture on its page or a stated reason for
/// none.
#[test]
fn new_ideas_have_a_picture_or_a_reason() {
    let entries = |s: &str| -> Vec<serde_json::Value> { serde_json::from_str(s).unwrap() };
    let files = vec!["x".to_owned()];
    let pages = vec![(
        "a.md".to_owned(),
        "<figure class=\"diagram\">\n{{#include diagrams/x.svg}}\n</figure>\n".to_owned(),
    )];
    let good = entries(
        r#"[{"item":"FTR-1","page":"a.md","picture":"x.svg"},
            {"item":"FTR-2","page":"a.md","picture":null,"reason":"a field, not a flow"}]"#,
    );
    assert_eq!(
        new_idea_problems(&good, &files, &pages),
        Vec::<String>::new()
    );
    let no_reason = entries(r#"[{"item":"FTR-2","page":"a.md","picture":null,"reason":""}]"#);
    assert!(
        !new_idea_problems(&no_reason, &files, &pages).is_empty(),
        "an item with no picture and no reason passes"
    );
    let elsewhere = entries(r#"[{"item":"FTR-1","page":"b.md","picture":"x.svg"}]"#);
    assert!(
        !new_idea_problems(&elsewhere, &files, &pages).is_empty(),
        "a picture the entry's page does not include passes"
    );
    let missing = entries(r#"[{"item":"FTR-1","page":"a.md","picture":"y.svg"}]"#);
    assert!(
        !new_idea_problems(&missing, &files, &pages).is_empty(),
        "a picture file that does not exist passes"
    );

    let found = new_idea_problems(&release_pages(), &diagram_names(), &guide_pages());
    assert!(found.is_empty(), "{found:#?}");
}

/// What is wrong with the Docs workflow's check of built pages: after the build it finds the pages
/// from the includes (not from a list of names), greps each built page for `<svg` and fails the
/// job when one has none.
fn workflow_problems(wf: &str) -> Vec<String> {
    let Some(build) = wf.find("mdbook build") else {
        return vec!["the workflow does not build the guide".to_owned()];
    };
    let after = &wf[build..];
    let mut out = Vec::new();
    // The loop over the pages: `for f in $(grep -l …)` or `grep -l … | while IFS= read -r f`.
    let Some(for_line) = after.lines().find(|l| {
        let t = l.trim_start();
        t.starts_with("for ") || (t.contains("grep -l") && t.contains("| while "))
    }) else {
        return vec!["no step loops over the built pages".to_owned()];
    };
    if !(for_line.contains("grep -l") && for_line.contains("{{#include diagrams/")) {
        out.push(format!(
            "the page list is not found from the includes: {for_line}"
        ));
    }
    if !after.contains("<svg") {
        out.push("no step greps the built pages for <svg".to_owned());
    }
    if !after.contains("exit 1") {
        out.push("the check does not fail the job".to_owned());
    }
    out
}

/// DOC-004 R-7, DOC-008 R-6: the Docs workflow checks, after the build, that each built page that
/// includes a diagram holds an inline svg, the pages found from the includes.
#[test]
fn docs_workflow_checks_that_built_pages_hold_their_diagrams() {
    let good = "run: mdbook build docs/guide\n  for f in $(grep -l '{{#include diagrams/' docs/guide/*.md); do\n    grep -q '<svg' x || { exit 1; }\n  done\n";
    assert_eq!(workflow_problems(good), Vec::<String>::new());
    let piped = "run: mdbook build docs/guide\n  grep -l '{{#include diagrams/' docs/guide/*.md | while IFS= read -r f; do\n    grep -q '<svg' x || { exit 1; }\n  done\n";
    assert_eq!(workflow_problems(piped), Vec::<String>::new());
    let listed = good.replace(
        "$(grep -l '{{#include diagrams/' docs/guide/*.md)",
        "introduction registering",
    );
    assert!(
        !workflow_problems(&listed).is_empty(),
        "a hard-coded page list passes"
    );
    let no_fail = good.replace("exit 1", "true");
    assert!(
        !workflow_problems(&no_fail).is_empty(),
        "a check that does not fail the job passes"
    );

    let found = workflow_problems(&read(".github/workflows/docs.yml"));
    assert!(found.is_empty(), "{found:#?}");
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

/// DOC-012: the pairs of pictures in `text` with neither a heading nor at least 12 words of text
/// between them. A picture is a Markdown image, an `<img>`, a `{{#include diagrams/` line or a
/// mermaid block; a `<div class="brand-lockup">` (one picture in two themes) counts as one.
/// Words inside fenced code, figure tags and captions do not count.
fn adjacent_pictures(page: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut fence: Option<bool> = None; // Some(is_mermaid) while inside a fence
    let mut lockup = false;
    let mut caption = false;
    let mut last: Option<usize> = None;
    let mut words = 0usize;
    let mut picture = |n: usize, last: &mut Option<usize>, words: &mut usize| {
        if let Some(prev) = *last
            && *words < 12
        {
            out.push(format!(
                "{page}:{n}: picture follows the one at line {prev} with {words} words and no heading between"
            ));
        }
        *last = Some(n);
        *words = 0;
    };
    for (i, line) in text.lines().enumerate() {
        let n = i + 1;
        let t = line.trim_start();
        if let Some(mermaid) = fence {
            if t.starts_with("```") {
                fence = None;
            }
            let _ = mermaid;
            continue;
        }
        if t.starts_with("```") {
            let mermaid = t.trim_start_matches('`').trim().starts_with("mermaid");
            fence = Some(mermaid);
            if mermaid {
                picture(n, &mut last, &mut words);
            }
            continue;
        }
        if lockup {
            if t.starts_with("</div") {
                lockup = false;
            }
            continue;
        }
        if t.starts_with("<div class=\"brand-lockup\"") {
            lockup = true;
            picture(n, &mut last, &mut words);
            continue;
        }
        if caption {
            caption = !t.contains("</figcaption");
            continue;
        }
        if t.starts_with("<figcaption") {
            caption = !t.contains("</figcaption");
            continue;
        }
        if t.starts_with("<figure") || t.starts_with("</figure") {
            continue;
        }
        if t.starts_with('#') {
            last = None;
            continue;
        }
        if t.contains("{{#include diagrams/") || t.starts_with("![") || t.contains("<img") {
            picture(n, &mut last, &mut words);
            continue;
        }
        words += t
            .split_whitespace()
            .filter(|w| w.chars().any(char::is_alphanumeric))
            .count();
    }
    out
}

fn markdown_pages(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
    {
        let p = e.expect("entry").path();
        if p.is_dir() {
            markdown_pages(&p, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            out.push(p);
        }
    }
}

/// DOC-012 R-1: no two pictures follow each other without a heading or 12 words between them.
#[test]
fn guide_pictures_are_never_adjacent() {
    let pair = "Intro.\n\n![One](a.png)\n\n![Two](b.png)\n";
    assert!(
        !adjacent_pictures("fault.md", pair).is_empty(),
        "two pictures in a row pass"
    );
    let sentence = "![One](a.png)\n\nThis second picture shows the page you reach after the first step is done.\n\n![Two](b.png)\n";
    assert!(adjacent_pictures("ok.md", sentence).is_empty());
    let heading = "![One](a.png)\n\n## Next\n\n![Two](b.png)\n";
    assert!(adjacent_pictures("ok.md", heading).is_empty());
    let caption = "{{#include diagrams/a.svg}}\n<figcaption>A long caption that has many many words in it, more than twelve of them, truly.</figcaption>\n![Two](b.png)\n";
    assert!(
        !adjacent_pictures("fault.md", caption).is_empty(),
        "caption words count as text"
    );
    let lockup =
        "<div class=\"brand-lockup\">\n  <img src=\"a.svg\">\n  <img src=\"b.svg\">\n</div>\n";
    assert!(adjacent_pictures("ok.md", lockup).is_empty());

    let root = repo_root();
    let mut pages = vec![root.join("README.md")];
    markdown_pages(&root.join(GUIDE), &mut pages);
    let mut found = Vec::new();
    for p in pages {
        let rel = p
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        found.extend(adjacent_pictures(&rel, &read(&rel)));
    }
    assert!(found.is_empty(), "{found:#?}");
}

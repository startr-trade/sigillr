//! The landing page and the three doors answer six questions first (DOC-007): a box with the rows
//! Who, What, When, Where, Why and How above the page's first `##` heading, each answer within
//! its word limit; the person's door says per step how long it takes and what can go wrong, and
//! the keys page shows the signing-keys screen. Each check runs once on a fixture string that
//! carries its fault. No network.

use sigillr_archtest::{read, repo_root};

/// The six rows of a box, in order.
const ROWS: [&str; 6] = ["Who", "What", "When", "Where", "Why", "How"];

/// A door's page, the reader it is for, and whether its box has a bold lead-in.
const DOORS: [(&str, &str, bool); 3] = [
    ("docs/guide/register-in-five-minutes.md", "person", true),
    (
        "docs/guide/use-sigillr-in-your-project.md",
        "maintainer",
        false,
    ),
    ("docs/guide/quickstart.md", "operator", false),
];

/// The most words in a door's answer, and in the landing page's.
const DOOR_LIMIT: usize = 30;
const LANDING_LIMIT: usize = 16;

/// The signing-keys screen the screenshot tool adds (T14), shown on the keys page after step 1.
const SIGNING_KEYS_SCREEN: &str = "signing-keys-1280.png";

fn count_words(text: &str) -> usize {
    text.split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
}

/// The page's lines above its first `##` heading, outside fenced code.
fn above_first_heading(page: &str) -> Vec<&str> {
    let mut in_fence = false;
    let mut out = Vec::new();
    for line in page.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if line.starts_with("## ") {
            break;
        }
        out.push(line);
    }
    out
}

/// A table row's cells, trimmed, with `*` emphasis taken off.
fn cells(line: &str) -> Vec<String> {
    let t = line.trim();
    let inner = t.strip_prefix('|').unwrap_or(t);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner
        .split('|')
        .map(|c| c.trim().trim_matches('*').trim().to_owned())
        .collect()
}

/// The box above the page's first `##` heading, as (row, answer), checked: six rows in order, no
/// heading of its own, each answer at most `limit` words, and a bold lead-in where `lead_in`.
fn box_of(page: &str, limit: usize, lead_in: bool) -> Result<Vec<(String, String)>, Vec<String>> {
    let lines = above_first_heading(page);
    let mut problems = Vec::new();
    let Some(first) = lines.iter().position(|l| {
        l.trim_start().starts_with('|') && cells(l).first().is_some_and(|c| c == ROWS[0])
    }) else {
        return Err(vec![
            "no box with a `Who` row above the first `##` heading".to_owned(),
        ]);
    };
    // The table starts at its header row: the first `|` line of the block holding `Who`.
    let start = (0..=first)
        .rev()
        .take_while(|&i| lines[i].trim_start().starts_with('|'))
        .last()
        .unwrap_or(first);
    if lines[..start]
        .iter()
        .skip(1)
        .any(|l| l.trim_start().starts_with('#'))
    {
        problems.push("the box sits under a heading of its own".to_owned());
    }
    if lead_in {
        let before = lines[..start].iter().rev().find(|l| !l.trim().is_empty());
        if !before.is_some_and(|l| l.trim_start().starts_with("**")) {
            problems.push("the box has no bold lead-in".to_owned());
        }
    }
    let rows: Vec<(String, String)> = lines[first..]
        .iter()
        .take_while(|l| l.trim_start().starts_with('|'))
        .map(|l| cells(l))
        .filter(|c| c.len() >= 2 && ROWS.contains(&c[0].as_str()))
        .map(|c| (c[0].clone(), c[1..].join(" ")))
        .collect();
    let labels: Vec<&str> = rows.iter().map(|(r, _)| r.as_str()).collect();
    if labels != ROWS {
        problems.push(format!("the box's rows are {labels:?}, not {ROWS:?}"));
    }
    for (row, answer) in &rows {
        let n = count_words(answer);
        if n == 0 || n > limit {
            problems.push(format!("{row}: {n} words, not 1 to {limit}"));
        }
    }
    if problems.is_empty() {
        Ok(rows)
    } else {
        Err(problems)
    }
}

fn answer<'a>(rows: &'a [(String, String)], row: &str) -> &'a str {
    rows.iter()
        .find(|(r, _)| r == row)
        .map_or("", |(_, a)| a.as_str())
}

/// What is wrong with a door's box, for its reader.
fn door_problems(page: &str, reader: &str, lead_in: bool) -> Vec<String> {
    let rows = match box_of(page, DOOR_LIMIT, lead_in) {
        Ok(rows) => rows,
        Err(p) => return p,
    };
    let how = answer(&rows, "How").to_lowercase();
    let mut out = Vec::new();
    match reader {
        "person" => {
            if !(how.chars().any(|c| c.is_ascii_digit()) && how.contains("minute")) {
                out.push(format!("the person's How names no time: {how}"));
            }
        }
        "operator" => {
            for script in ["quickstart.sh", "quickstart.ps1"] {
                if !how.contains(script) {
                    out.push(format!("the operator's How does not name {script}"));
                }
            }
        }
        _ => {}
    }
    out
}

/// What is wrong with the landing page's box: its rows within the landing limit, a bold lead-in,
/// and the Who row naming the three readers.
fn landing_problems(page: &str) -> Vec<String> {
    let rows = match box_of(page, LANDING_LIMIT, true) {
        Ok(rows) => rows,
        Err(p) => return p,
    };
    let who = answer(&rows, "Who").to_lowercase();
    let mut out = Vec::new();
    if !(who.contains("person") || who.contains("people")) {
        out.push(format!("Who does not name a person: {who}"));
    }
    for reader in ["maintainer", "operator"] {
        if !who.contains(reader) {
            out.push(format!("Who does not name the {reader}: {who}"));
        }
    }
    out
}

/// A sample box for the fixtures, with `skip` left out.
fn sample_box(skip: &str, how: &str) -> String {
    let mut s = String::from("**At a glance.**\n\n| | |\n|---|---|\n");
    for row in ROWS.iter().filter(|r| **r != skip) {
        let a = if *row == "How" {
            how
        } else {
            "a person, a maintainer or an operator"
        };
        s.push_str(&format!("| **{row}** | {a} |\n"));
    }
    s
}

/// DOC-007 R-5: the landing page opens with the six-row box, each answer at most 16 words, its
/// Who naming the three readers.
#[test]
fn landing_has_the_six_questions() {
    let good = format!("# Sigillr\n\n{}\n## Pick your door\n", sample_box("", "go"));
    assert_eq!(landing_problems(&good), Vec::<String>::new());
    let long = format!(
        "# Sigillr\n\n{}\n## Pick your door\n",
        sample_box("", &"word ".repeat(17))
    );
    assert!(
        !landing_problems(&long).is_empty(),
        "an answer over 16 words passes"
    );

    let found = landing_problems(&read("docs/guide/introduction.md"));
    assert!(found.is_empty(), "introduction.md: {found:#?}");
}

/// DOC-007 R-5: each door opens with the six-row box for its reader, above its first `##` heading;
/// the person's How names a time and the operator's both quickstart scripts.
#[test]
fn each_door_has_the_six_questions() {
    let fault = format!(
        "# Register in five minutes\n\n{}\n## 1. Make a certificate\n",
        sample_box("Why", "five commands, about 4 minutes")
    );
    assert!(
        door_problems(&fault, "person", true)
            .iter()
            .any(|p| p.contains("rows")),
        "a door missing Why passes"
    );
    let good = format!(
        "# Quickstart\n\n{}\n## What you get\n",
        sample_box("", "`scripts/quickstart.sh` or `scripts\\quickstart.ps1`")
    );
    assert_eq!(
        door_problems(&good, "operator", false),
        Vec::<String>::new()
    );

    let mut bad = Vec::new();
    for (page, reader, lead_in) in DOORS {
        for p in door_problems(&read(page), reader, lead_in) {
            bad.push(format!("{page}: {p}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// What is wrong with the steps of the person's door: each `## <n>.` step has a line starting
/// `Takes` with a number and a line starting `If it goes wrong`.
fn steps_problems(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut steps = 0;
    for part in page.split("\n## ").skip(1) {
        let heading = part.lines().next().unwrap_or_default();
        if !heading.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        steps += 1;
        let plain: Vec<String> = part
            .lines()
            .map(|l| l.trim().trim_start_matches(['-', '*', '_', ' ']).to_owned())
            .collect();
        if !plain
            .iter()
            .any(|l| l.starts_with("Takes") && l.chars().any(|c| c.is_ascii_digit()))
        {
            out.push(format!("step `{heading}` does not say how long it takes"));
        }
        if !plain.iter().any(|l| l.starts_with("If it goes wrong")) {
            out.push(format!("step `{heading}` does not say what can go wrong"));
        }
    }
    if steps != 5 {
        out.push(format!("the page has {steps} numbered steps, not 5"));
    }
    out
}

/// DOC-007 R-7: each of the five steps of the person's door says how long it takes and what can go
/// wrong.
#[test]
fn register_steps_state_time_and_trouble() {
    let step = |n: u8, takes: bool| {
        let t = if takes { "**Takes:** 1 minute.\n" } else { "" };
        format!("\n## {n}. Step\n\nDo it.\n\n{t}**If it goes wrong:** retry.\n")
    };
    let good: String = (1..=5).map(|n| step(n, true)).collect();
    assert_eq!(
        steps_problems(&format!("# R\n{good}")),
        Vec::<String>::new()
    );
    let fault: String = (1..=5).map(|n| step(n, n != 3)).collect();
    assert!(
        !steps_problems(&format!("# R\n{fault}")).is_empty(),
        "a step without its time passes"
    );

    let found = steps_problems(&read("docs/guide/register-in-five-minutes.md"));
    assert!(found.is_empty(), "{found:#?}");
}

/// What is wrong with the keys page's screenshot: shown once with an alt text, after step 1 of
/// its steps and before step 2.
fn keys_screen_problems(page: &str) -> Vec<String> {
    let target = format!("](images/screens/{SIGNING_KEYS_SCREEN})");
    let lines: Vec<&str> = page.lines().collect();
    let at: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains(&target))
        .collect();
    if at.len() != 1 {
        return vec![format!(
            "the page shows {SIGNING_KEYS_SCREEN} {} times, not once",
            at.len()
        )];
    }
    let at = at[0];
    let mut out = Vec::new();
    let alt = lines[at]
        .split("![")
        .nth(1)
        .and_then(|a| a.split("](").next())
        .unwrap_or_default();
    if alt.trim().is_empty() {
        out.push("the screenshot has no alt text".to_owned());
    }
    let step1 = lines.iter().position(|l| l.starts_with("1. "));
    let step2 = lines.iter().position(|l| l.starts_with("2. "));
    if !(step1.is_some_and(|s| s < at) && step2.is_some_and(|s| at < s)) {
        out.push("the screenshot is not between step 1 and step 2".to_owned());
    }
    out
}

/// DOC-007 R-7: the keys page shows the signing-keys screen after step 1, and the screenshot tool
/// made it (it is in the manifest and on disk).
#[test]
fn keys_page_shows_the_signing_keys_screen() {
    let shot = format!("![The signing keys page](images/screens/{SIGNING_KEYS_SCREEN})");
    let good = format!("## Steps\n\n1. Open it.\n\n   {shot}\n\n2. Save it.\n");
    assert_eq!(keys_screen_problems(&good), Vec::<String>::new());
    let fault = format!("## Steps\n\n{shot}\n\n1. Open it.\n2. Save it.\n");
    assert!(
        !keys_screen_problems(&fault).is_empty(),
        "a screenshot above step 1 passes"
    );

    let mut found = keys_screen_problems(&read("docs/guide/keys.md"));
    let manifest = read("docs/guide/images/screens/manifest.json");
    if !manifest.contains(&format!("\"file\": \"{SIGNING_KEYS_SCREEN}\"")) {
        found.push(format!("{SIGNING_KEYS_SCREEN} is not in the manifest"));
    }
    if !repo_root()
        .join("docs/guide/images/screens")
        .join(SIGNING_KEYS_SCREEN)
        .is_file()
    {
        found.push(format!("{SIGNING_KEYS_SCREEN} does not exist"));
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// The guide's page links in a text: the targets of `](...)` that name a `.md` page without a
/// scheme, with any `#anchor` cut off, resolved against the folder of `from`.
fn page_links(from: &str, text: &str) -> Vec<String> {
    let dir = from.rsplit_once('/').map_or("", |(d, _)| d);
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("](") {
        let after = &rest[i + 2..];
        let end = after.find(')').unwrap_or(after.len());
        let target = after[..end].split('#').next().unwrap_or_default();
        rest = &after[end..];
        if !target.ends_with(".md") || target.contains("://") || target.starts_with('/') {
            continue;
        }
        let mut parts: Vec<&str> = if dir.is_empty() {
            Vec::new()
        } else {
            dir.split('/').collect()
        };
        for seg in target.split('/') {
            match seg {
                "." | "" => {}
                ".." => {
                    parts.pop();
                }
                s => parts.push(s),
            }
        }
        out.push(parts.join("/"));
    }
    out
}

/// The wanted pages that `start` does not reach within `hops` links, over `pages` (path, text).
fn unreached(
    pages: &[(String, String)],
    start: &str,
    hops: usize,
    wanted: &[String],
) -> Vec<String> {
    let text_of = |p: &str| pages.iter().find(|(n, _)| n == p).map(|(_, t)| t.as_str());
    let mut seen: Vec<String> = vec![start.to_owned()];
    let mut frontier = vec![start.to_owned()];
    for _ in 0..hops {
        let mut next = Vec::new();
        for page in &frontier {
            for link in page_links(page, text_of(page).unwrap_or_default()) {
                if !seen.contains(&link) {
                    seen.push(link.clone());
                    next.push(link);
                }
            }
        }
        frontier = next;
    }
    wanted
        .iter()
        .filter(|w| !seen.contains(w))
        .cloned()
        .collect()
}

/// Every guide page the summary lists, outside `releases/`, and the landing page itself.
fn summary_pages() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in page_links("SUMMARY.md", &read("docs/guide/SUMMARY.md")) {
        if !t.starts_with("releases/") && t != "introduction.md" && !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

/// The pages of `fixtures/release-pages.json` (T1 of DOC-008 writes it; absent, none).
fn release_page_names() -> Vec<String> {
    let path = repo_root().join("crates/sigillr-archtest/tests/all/fixtures/release-pages.json");
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let v: serde_json::Value = serde_json::from_str(&text).expect("release-pages.json is JSON");
    v.as_array()
        .expect("a list of entries")
        .iter()
        .filter_map(|e| e["page"].as_str().map(str::to_owned))
        .collect()
}

/// DOC-008 R-5: from the landing page, at most two links reach the page of every visible item of
/// the release and every page the summary lists (outside the release notes).
#[test]
fn every_visible_item_page_is_two_links_from_the_landing_page() {
    let page = |n: &str, t: &str| (n.to_owned(), t.to_owned());
    let pages = vec![
        page("introduction.md", "[a](a.md) and [door](door.md#top)"),
        page("door.md", "[b](sub/b.md)"),
        page("a.md", "[c](../c.md) [x](https://example.org/x.md)"),
        page("sub/b.md", "[d](d.md) [up](../a.md)"),
        page("sub/d.md", ""),
    ];
    let want = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        unreached(
            &pages,
            "introduction.md",
            2,
            &want(&["a.md", "door.md", "sub/b.md"])
        ),
        Vec::<String>::new()
    );
    assert_eq!(
        unreached(&pages, "introduction.md", 2, &want(&["sub/d.md"])),
        want(&["sub/d.md"]),
        "a page three links away passes"
    );
    assert_eq!(
        unreached(&pages, "introduction.md", 2, &want(&["c.md"])),
        Vec::<String>::new(),
        "a link that leaves the page's folder is read from there"
    );
    assert_eq!(
        unreached(&pages, "introduction.md", 2, &want(&["orphan.md"])),
        want(&["orphan.md"]),
        "a page nothing links passes"
    );

    let root = repo_root().join("docs/guide");
    let mut names = Vec::new();
    let mut wanted = release_page_names();
    wanted.extend(summary_pages());
    wanted.sort();
    wanted.dedup();
    for p in &wanted {
        names.push(p.clone());
    }
    let mut all = vec!["introduction.md".to_owned()];
    all.extend(names);
    all.sort();
    all.dedup();
    let texts: Vec<(String, String)> = all
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(root.join(&p)).unwrap_or_default();
            (p, text)
        })
        .collect();
    let missing = unreached(&texts, "introduction.md", 2, &wanted);
    assert!(
        missing.is_empty(),
        "no path of two links from the landing page to: {missing:#?}"
    );
}

/// What is wrong with a screen's pair in the manifest: the entry `screen` names, and an entry for
/// the same screen (page, route, persona, width) in each of the light and the dark theme.
fn screen_problems(manifest: &serde_json::Value, screens: &[String]) -> Vec<String> {
    let images = manifest["images"].as_array().cloned().unwrap_or_default();
    let key = |i: &serde_json::Value| {
        (
            i["page"].as_str().unwrap_or_default().to_owned(),
            i["route"].as_str().unwrap_or_default().to_owned(),
            i["persona"].as_str().unwrap_or_default().to_owned(),
            i["width"].as_u64().unwrap_or_default(),
        )
    };
    let mut out = Vec::new();
    for screen in screens {
        let Some(entry) = images.iter().find(|i| i["file"].as_str() == Some(screen)) else {
            out.push(format!("{screen} is not in the manifest"));
            continue;
        };
        for theme in ["light", "dark"] {
            let has = images
                .iter()
                .any(|i| key(i) == key(entry) && i["theme"].as_str() == Some(theme));
            if !has {
                out.push(format!("{screen} has no {theme} entry in the manifest"));
            }
        }
    }
    out
}

/// DOC-008 R-7: each screen the release fixture names is in the manifest, in both themes.
#[test]
fn release_screens_are_in_the_manifest() {
    let manifest: serde_json::Value = serde_json::from_str(
        r#"{"images":[
        {"file":"a-1280.png","page":"A","route":"/a","persona":"p","width":1280,"theme":"light"},
        {"file":"a-1280-dark.png","page":"A","route":"/a","persona":"p","width":1280,"theme":"dark"},
        {"file":"b-1280.png","page":"B","route":"/b","persona":"p","width":1280,"theme":"light"}]}"#,
    )
    .unwrap();
    assert_eq!(
        screen_problems(&manifest, &["a-1280.png".to_owned()]),
        Vec::<String>::new()
    );
    assert!(
        screen_problems(&manifest, &["b-1280.png".to_owned()])
            .iter()
            .any(|p| p.contains("no dark")),
        "a screen with only the light theme passes"
    );
    assert!(
        !screen_problems(&manifest, &["c-1280.png".to_owned()]).is_empty(),
        "a screen missing from the manifest passes"
    );

    let path = repo_root().join("crates/sigillr-archtest/tests/all/fixtures/release-pages.json");
    let screens: Vec<String> = std::fs::read_to_string(path)
        .ok()
        .map(|t| serde_json::from_str::<serde_json::Value>(&t).expect("JSON"))
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|e| e["screen"].as_str().map(str::to_owned))
        .collect();
    let real: serde_json::Value =
        serde_json::from_str(&read("docs/guide/images/screens/manifest.json"))
            .expect("manifest.json is JSON");
    let found = screen_problems(&real, &screens);
    assert!(found.is_empty(), "{found:#?}");
}

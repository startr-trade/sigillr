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

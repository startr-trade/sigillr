//! The "Use Sigillr in your project" page (DOC-006): four short sections, unreleased features only
//! in the marked section, a paragraph to paste, copy commands that match the verifying page, and no
//! email address. No network.

use sigillr_archtest::read;

const PAGE: &str = "docs/guide/use-sigillr-in-your-project.md";
const START: &str = "<!-- commit-checks:start -->";
const END: &str = "<!-- commit-checks:end -->";

/// The text of a page with the contents of fenced code blocks left out.
fn prose(text: &str) -> String {
    let mut in_fence = false;
    let mut out = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The lines inside the fenced code blocks that follow `after` in `text`.
fn fence_after<'a>(text: &'a str, after: &str) -> &'a str {
    let rest = text
        .split_once(after)
        .unwrap_or_else(|| panic!("`{after}` is on the page"))
        .1;
    let body = rest.split_once("```").expect("a code fence follows").1;
    let body = body.split_once('\n').expect("fence line ends").1;
    body.split("```").next().expect("fence closes")
}

fn has_email(text: &str) -> bool {
    let b = text.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    (1..b.len().saturating_sub(1)).any(|i| b[i] == b'@' && word(b[i - 1]) && word(b[i + 1]))
}

/// DOC-006 R-1: the four sections, in order, each at most 200 words outside code, and the page is
/// in the summary.
#[test]
fn use_page_has_the_four_sections_each_short() {
    let page = read(PAGE);
    let text = prose(&page);
    let heads = [
        "## What you get",
        "## What it costs",
        "## If Sigillr disappears",
        "## How to start",
    ];
    let mut at = 0;
    let mut starts = Vec::new();
    for h in heads {
        let i = text[at..]
            .find(&format!("\n{h}\n"))
            .unwrap_or_else(|| panic!("`{h}` is there, in order"))
            + at;
        starts.push(i);
        at = i + 1;
    }
    for (n, h) in heads.iter().enumerate() {
        let end = starts.get(n + 1).copied().unwrap_or(text.len());
        let section = &text[starts[n]..end];
        let section = section.split(START).next().unwrap_or(section);
        let words = section
            .lines()
            .skip(1)
            .map(|l| l.split_whitespace().count())
            .sum::<usize>();
        assert!(words <= 200, "`{h}` has {words} words outside code");
    }
    assert!(
        read("docs/guide/SUMMARY.md").contains("(use-sigillr-in-your-project.md)"),
        "the page is in SUMMARY.md"
    );
}

/// The unreleased terms of `fixtures/unreleased-features.json`, lower case: words and phrases, each
/// a string or `{ "term" | "phrase": <text>, "item": <code> }` (DOC-008).
fn unreleased_terms() -> Vec<String> {
    let v: serde_json::Value = serde_json::from_str(&read(
        "crates/sigillr-archtest/tests/fixtures/unreleased-features.json",
    ))
    .expect("unreleased-features.json is JSON");
    ["words", "phrases"]
        .iter()
        .flat_map(|k| v[k].as_array().cloned().unwrap_or_default())
        .map(|e| {
            let t = e.get("term").or_else(|| e.get("phrase")).unwrap_or(&e);
            t.as_str().expect("a term").to_lowercase()
        })
        .collect()
}

/// The terms found in `text` outside the marked section, whole words for a single word. The marked
/// section is optional: once the checks it covered are released it is gone.
fn unreleased_outside_marks(page: &str, banned: &[String]) -> Vec<String> {
    let mut problems = Vec::new();
    let outside = match (page.find(START), page.find(END)) {
        (Some(s), Some(e)) if s < e => {
            if !page[s..e].to_lowercase().contains("not released") {
                problems.push("the marked section does not say `not released`".to_owned());
            }
            format!("{}{}", &page[..s], &page[e..])
        }
        (None, None) => page.to_owned(),
        _ => {
            problems.push("the markers are missing one, or out of order".to_owned());
            page.to_owned()
        }
    };
    let text = prose(&outside).to_lowercase();
    let words: Vec<&str> = text
        .split(|c: char| !(c.is_alphanumeric() || c == '-' || c == ':'))
        .collect();
    for term in banned {
        let found = if term.contains(' ') || term.contains('-') {
            text.contains(term.as_str())
        } else {
            words.contains(&term.as_str())
        };
        if found {
            problems.push(format!("`{term}` appears outside the marked section"));
        }
    }
    problems
}

/// DOC-006 R-2, DOC-008 R-8: a term of the unreleased list (GPG only once v0.2.2 ships the rest)
/// appears only between the markers, if the page has any, and the markers say so.
#[test]
fn use_page_names_unreleased_features_only_in_the_marked_section() {
    let banned = vec!["gpg".to_owned(), "gpg key".to_owned()];
    let marked = format!("# P\n\n{START}\nNot released: GPG keys.\n{END}\n\nText.\n");
    assert_eq!(
        unreleased_outside_marks(&marked, &banned),
        Vec::<String>::new()
    );
    assert_eq!(
        unreleased_outside_marks("# P\n\nSSH keys work.\n", &banned),
        Vec::<String>::new(),
        "a page without markers and without the terms passes"
    );
    let leak = format!("# P\n\nBind a GPG key.\n\n{START}\nNot released.\n{END}\n");
    assert!(
        !unreleased_outside_marks(&leak, &banned).is_empty(),
        "a GPG term outside the markers passes"
    );
    let plain = "# P\n\nBind a GPG key.\n";
    assert!(
        !unreleased_outside_marks(plain, &banned).is_empty(),
        "a GPG term on a page without markers passes"
    );
    let silent = format!("# P\n\n{START}\nSoon: GPG.\n{END}\n");
    assert!(
        !unreleased_outside_marks(&silent, &banned).is_empty(),
        "a marked section that does not say `not released` passes"
    );

    let banned = unreleased_terms();
    assert!(banned.iter().any(|t| t == "gpg"), "the list names GPG");
    let found = unreleased_outside_marks(&read(PAGE), &banned);
    assert!(found.is_empty(), "{found:#?}");
}

/// DOC-006 R-3: a paragraph to paste into CONTRIBUTING, at most 80 words, naming a pseudonym and
/// the permanence of what is published.
#[test]
fn use_page_has_a_pasteable_contributing_paragraph() {
    let page = read(PAGE);
    let paragraph = fence_after(&page, "Paste this into CONTRIBUTING.md");
    let words = paragraph.split_whitespace().count();
    assert!(words <= 80, "the paragraph has {words} words");
    assert!(paragraph.contains("pseudonym"), "it names a pseudonym");
    assert!(
        paragraph.contains("public for good") || paragraph.contains("permanent"),
        "it says what is published is permanent"
    );
    assert!(!has_email(paragraph), "it holds no email address");
}

/// DOC-006 R-4: the copy commands are those of the verifying page.
#[test]
fn use_page_copy_commands_match_the_verifying_page() {
    let page = read(PAGE);
    let verifying = read("docs/guide/verifying-the-registry.md");
    let lines: Vec<&str> = verifying.lines().collect();
    for first in [
        "git clone ",
        "git config gpg.ssh.allowedSignersFile ",
        "git verify-commit HEAD",
        "sigillr sync ",
    ] {
        let line = page
            .lines()
            .find(|l| l.starts_with(first))
            .unwrap_or_else(|| panic!("the page has a `{first}` line"));
        assert!(
            lines.contains(&line),
            "verifying-the-registry.md has the line `{line}`"
        );
    }
    // The whole sync command, line by line.
    let start = page
        .lines()
        .position(|l| l.starts_with("sigillr sync "))
        .unwrap();
    for line in page.lines().skip(start).take(4) {
        assert!(
            lines.contains(&line),
            "verifying-the-registry.md has the line `{line}`"
        );
    }
}

/// DOC-006 R-5: no email address; the one figure it gives (the client's 60 second cap) is as the
/// client page states it.
#[test]
fn use_page_has_no_email_address_and_its_figures_match_their_sources() {
    let page = read(PAGE);
    assert!(!has_email(&page), "the page holds an email address");
    assert!(
        page.contains("60 seconds"),
        "the page gives the cache cap in seconds"
    );
    assert!(
        read("docs/guide/client-library.md").contains("60 s"),
        "the client page states the 60 s cap"
    );
    for word in page.split(|c: char| !(c.is_alphanumeric() || c == '-')) {
        let id_like = (word.starts_with("qs-") || word.ends_with("-seal")) && word.len() > 3;
        assert!(
            !id_like || ["qs-3f9a1c2e", "demo-seal", "shot-seal"].contains(&word),
            "unexpected user_id `{word}`"
        );
    }
}

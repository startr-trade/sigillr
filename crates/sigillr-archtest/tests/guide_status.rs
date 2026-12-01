//! What the README and the guide say about the release (DOC-007): the README lists the release
//! and nothing planned as working, the public instance's state lives in one snippet, its host is
//! named only on the pages that list it, no page names an unreleased feature outside the pages
//! that list plans, the edited pages do not grow past their allowance, and shipped text carries no
//! email address and no board link. Each check runs once on a fixture string that carries its
//! fault, so it is seen to fail. No network.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use sigillr_archtest::{read, repo_root};

const SNIPPET: &str = "docs/guide/snippets/public-instance.txt";

/// The sentence of state `pending`, word for word.
const PENDING: &str = "The public instance, sigillr.provr.dev, is run by provr and is being deployed; the addresses in this guide's examples answer once it runs.";

/// The sentence of state `live`, word for word (the README tests required it before DOC-007).
const LIVE: &str = "The public instance is run by provr at sigillr.provr.dev.";

/// The include the landing page uses to show line 2 of the snippet.
const INCLUDE: &str = "{{#include snippets/public-instance.txt:2:}}";

/// The public instance's host.
const HOST: &str = "sigillr.provr.dev";

/// The pages that may name the host (paths under `docs/guide`, and the README). The landing page
/// names it only through the snippet's include.
const HOST_PAGES: &[&str] = &[
    "client-library.md",
    "instance-document.md",
    "oidc.md",
    "verifying-the-registry.md",
    "write-a-verifier.md",
    // DOC-006's page names the instance in its copyable README paragraph and its sync commands.
    "use-sigillr-in-your-project.md",
    "README.md",
    // FEAT-043's page shows the public instance's Fulcio entry and cosign commands.
    "sigstore.md",
    // FEAT-042: the did:web example resolves the public instance's DID.
    "interoperability.md",
    // FTR-005: the git commit check sets the public instance with git config.
    "verifying-git-commits.md",
];

/// The roadmap line, the one Status line that may speak of plans.
const ROADMAP_LINE: &str = "Everything else is planned: see [the roadmap](docs/guide/roadmap.md).";

// ---------------------------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------------------------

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

/// The highest `v<major>.<minor>.<patch>.md` under `docs/guide/releases/`.
fn released_version() -> Version {
    let dir = repo_root().join("docs/guide/releases");
    std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            parse_version(name.strip_prefix('v')?.strip_suffix(".md")?)
        })
        .max()
        .expect("a release notes page v<major>.<minor>.<patch>.md")
}

/// The text of the `## <heading>` section, up to the next `## `, if there is one.
fn section<'a>(text: &'a str, heading: &str) -> Option<&'a str> {
    let marker = format!("\n## {heading}");
    let start = text.find(&marker)? + marker.len();
    let body = &text[start..];
    let end = body.find("\n## ").unwrap_or(body.len());
    Some(&body[..end])
}

/// A word, matched whole and case-insensitively.
fn has_word(text: &str, word: &str) -> bool {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| w == word)
}

/// Every `.md` file under `docs/guide`, as a path relative to it with `/`, skipping the release
/// notes (they record what each release was and are not edited afterwards).
fn guide_pages() -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("guide folder is readable") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n == "releases") {
                    continue;
                }
                walk(&path, root, out);
            } else if path.extension().is_some_and(|e| e == "md") {
                let rel: PathBuf = path.strip_prefix(root).expect("under root").to_path_buf();
                out.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    let root = repo_root().join("docs/guide");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    out.sort();
    out
}

/// The README and every guide page but the release notes, as (name, text); the README is named
/// `README.md`, a guide page by its path under `docs/guide`.
fn shipped_pages() -> Vec<(String, String)> {
    let mut out = vec![("README.md".to_owned(), read("README.md"))];
    for p in guide_pages() {
        let text = read(&format!("docs/guide/{p}"));
        out.push((p, text));
    }
    out
}

/// A page's lines outside fenced code blocks.
fn prose_lines(text: &str) -> Vec<&str> {
    let mut in_fence = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            out.push(line);
        }
    }
    out
}

/// Whether `text` holds an email address in its prose: outside fenced code and inline code
/// spans, a token that is not a URL with `local@domain.tld` in it. Key types such as
/// `sk-ssh-ed25519@openssh.com`, image digests and connection strings sit in code, where they are
/// commands and formats, not someone's address.
fn has_email(text: &str) -> bool {
    let local = |c: char| c.is_ascii_alphanumeric() || "._%+-".contains(c);
    let domain = |c: char| c.is_ascii_alphanumeric() || ".-".contains(c);
    prose_lines(text).iter().any(|line| {
        // Inline code spans are the odd-numbered pieces between backticks.
        let prose: String = line.split('`').step_by(2).collect::<Vec<_>>().join(" ");
        prose
            .split(|c: char| c.is_whitespace() || "<>()[]\"',;".contains(c))
            .filter(|t| !t.contains("://"))
            .any(|t| {
                t.match_indices('@').any(|(i, _)| {
                    let before = t[..i].chars().next_back().is_some_and(local);
                    let host: String = t[i + 1..].chars().take_while(|c| domain(*c)).collect();
                    let host = host.trim_end_matches('.');
                    before
                        && host.contains('.')
                        && host.split('.').all(|p| !p.is_empty())
                        && host.rsplit('.').next().is_some_and(|tld| {
                            tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
                        })
                })
            })
    })
}

fn json(rel: &str) -> serde_json::Value {
    serde_json::from_str(&read(rel)).unwrap_or_else(|e| panic!("{rel} is not JSON: {e}"))
}

fn strings(v: &serde_json::Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .unwrap_or_else(|| panic!("`{key}` is a list"))
        .iter()
        .map(|s| s.as_str().expect("a string").to_owned())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The unreleased-term guard (R-8)
// ---------------------------------------------------------------------------------------------

/// `fixtures/unreleased-features.json`: whole words (the landing guard's list), phrases (searched
/// case-insensitively on every page), the pages that list plans, and the marker that lets a line
/// say a thing is not planned.
struct Unreleased {
    phrases: Vec<String>,
    plan_pages: Vec<String>,
    marker: String,
}

fn unreleased() -> Unreleased {
    let v = json("crates/sigillr-archtest/tests/fixtures/unreleased-features.json");
    let words = strings(&v, "words");
    assert!(
        !words.iter().any(|w| w == "ssh"),
        "`ssh` left the word list: SSH keys ship (FEAT-041)"
    );
    Unreleased {
        phrases: strings(&v, "phrases")
            .iter()
            .map(|p| p.to_lowercase())
            .collect(),
        plan_pages: strings(&v, "plan_pages"),
        marker: v["not_planned_marker"]
            .as_str()
            .expect("`not_planned_marker` is a string")
            .to_lowercase(),
    }
}

/// The lines of `text` (outside code) that name an unreleased phrase, as `line: phrase`; a line
/// that says the thing is not planned is allowed.
fn unreleased_hits(text: &str, list: &Unreleased) -> Vec<String> {
    let mut out = Vec::new();
    for (n, line) in prose_lines(text).iter().enumerate() {
        let lower = line.to_lowercase();
        if lower.contains(&list.marker) {
            continue;
        }
        for p in &list.phrases {
            if lower.contains(p.as_str()) {
                out.push(format!("{}: `{p}` in {}", n + 1, line.trim()));
            }
        }
    }
    out
}

/// DOC-007 R-8: no guide page and not the README names an unreleased feature, outside the pages
/// that list plans and lines saying a thing is not planned.
#[test]
fn guide_names_no_unreleased_term_outside_its_pages() {
    let list = unreleased();

    // The fault, once: a guide page naming `gpg key` outside the plan pages (did:web shipped with
    // FEAT-042 and NIP-05 names with FEAT-044, so neither is the example).
    let fault = "# Looking up keys\n\nEach identity has a GPG key.\n";
    assert!(
        !unreleased_hits(fault, &list).is_empty(),
        "the guard misses `gpg key` on a page"
    );
    let allowed = "| GPG keys | not planned until an OpenPGP library passes (FTR-018) |\n";
    assert!(unreleased_hits(allowed, &list).is_empty());

    let mut bad = Vec::new();
    for (name, text) in shipped_pages() {
        if list.plan_pages.contains(&name) {
            continue;
        }
        for hit in unreleased_hits(&text, &list) {
            bad.push(format!("{name}:{hit}"));
        }
    }
    assert!(
        bad.is_empty(),
        "pages name unreleased features:\n{}",
        bad.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// The README's Status (R-1)
// ---------------------------------------------------------------------------------------------

/// What is wrong with the README's Status, given the newest released version.
fn readme_problems(readme: &str, released: Version, list: &Unreleased) -> Vec<String> {
    let mut out = Vec::new();
    let Some(status) = section(readme, "Status") else {
        return vec!["the README has no `## Status`".to_owned()];
    };
    let line = format!("Released version: {}", show(released));
    if !status.lines().any(|l| l == line) {
        out.push(format!("Status lacks the line `{line}`"));
    }
    for l in status.lines() {
        if l == ROADMAP_LINE {
            continue;
        }
        for word in ["will", "soon", "planned"] {
            if has_word(l, word) {
                out.push(format!("Status line uses `{word}`: {l}"));
            }
        }
    }
    if !status.lines().any(|l| l == ROADMAP_LINE) {
        out.push("Status lacks the roadmap line".to_owned());
    }
    for hit in unreleased_hits(readme, list) {
        out.push(format!("README names an unreleased feature: {hit}"));
    }
    out
}

/// DOC-007 R-1: the README's Status names the newest release, uses no future tense but in the
/// roadmap line, and the README names no unreleased feature.
#[test]
fn readme_lists_the_release_and_nothing_planned_as_working() {
    let list = unreleased();
    let fault = format!(
        "# Sigillr\n\n## Status\n\nReleased version: 0.2.0\n\n- Organisations will come soon.\n\n{ROADMAP_LINE}\n\n## Install\n"
    );
    let found = readme_problems(&fault, (0, 2, 0), &list);
    assert!(
        found.iter().any(|p| p.contains("`will`")),
        "the check misses `will` in Status: {found:?}"
    );

    let found = readme_problems(&read("README.md"), released_version(), &list);
    assert!(found.is_empty(), "README: {found:#?}");
}

// ---------------------------------------------------------------------------------------------
// The public instance's state (R-2)
// ---------------------------------------------------------------------------------------------

/// What is wrong with the snippet itself: line 1 is the state, line 2 the sentence of that state.
fn snippet_problems(snippet: &str) -> Vec<String> {
    let lines: Vec<&str> = snippet.lines().collect();
    if lines.len() != 2 {
        return vec![format!("the snippet has {} lines, not 2", lines.len())];
    }
    let mut out = Vec::new();
    let sentence = lines[1];
    if sentence.split_whitespace().count() > 30 {
        out.push("the sentence has more than 30 words".to_owned());
    }
    match lines[0] {
        "state: pending" => {
            if sentence != PENDING || !sentence.contains("being deployed") {
                out.push(format!(
                    "state pending needs the pending sentence: {sentence}"
                ));
            }
        }
        "state: live" => {
            if sentence != LIVE {
                out.push(format!("state live needs `{LIVE}`: {sentence}"));
            }
            for word in ["live", "available", "up", "online"] {
                if has_word(sentence, word) {
                    out.push(format!("the live sentence claims `{word}`"));
                }
            }
        }
        other => out.push(format!(
            "line 1 is `{other}`, not `state: pending` or `state: live`"
        )),
    }
    out
}

/// What is wrong with the copies: the README's Status holds line 2 as a line of its own, and the
/// landing page includes line 2 exactly once.
fn copies_problems(snippet: &str, readme: &str, landing: &str) -> Vec<String> {
    let mut out = Vec::new();
    let sentence = snippet.lines().nth(1).unwrap_or_default();
    let status = section(readme, "Status").unwrap_or_default();
    if !status.lines().any(|l| l == sentence) {
        out.push("the README's Status lacks line 2 of the snippet".to_owned());
    }
    let n = landing.matches(INCLUDE).count();
    if n != 1 {
        out.push(format!(
            "the landing page includes the snippet {n} times, not once"
        ));
    }
    out
}

/// DOC-007 R-2: the snippet's sentence follows its state, and the README and the landing page show
/// it.
#[test]
fn public_instance_sentence_follows_its_state() {
    let fault = format!("state: live\n{PENDING}\n");
    assert!(
        !snippet_problems(&fault).is_empty(),
        "state live with the pending sentence passes"
    );
    let good_readme = format!("# S\n\n## Status\n\n{PENDING}\n\n## Install\n");
    assert!(
        copies_problems(
            &format!("state: pending\n{PENDING}\n"),
            &good_readme,
            INCLUDE
        )
        .is_empty()
    );

    let snippet = read(SNIPPET);
    let mut found = snippet_problems(&snippet);
    found.extend(copies_problems(
        &snippet,
        &read("README.md"),
        &read("docs/guide/introduction.md"),
    ));
    assert!(found.is_empty(), "{found:#?}");
}

/// The pages of `pages` that name the host but are not on the list.
fn host_problems(pages: &[(String, String)]) -> Vec<String> {
    pages
        .iter()
        .filter(|(name, text)| text.contains(HOST) && !HOST_PAGES.contains(&name.as_str()))
        .map(|(name, _)| format!("{name} names {HOST}"))
        .collect()
}

/// DOC-007 R-2: only the listed pages name the public instance's host; the landing page shows it
/// through the snippet only.
#[test]
fn public_host_is_named_only_on_listed_pages() {
    let fault = vec![(
        "registering.md".to_owned(),
        format!("Log in at https://{HOST}/login.\n"),
    )];
    assert!(
        !host_problems(&fault).is_empty(),
        "a page off the list naming the host passes"
    );
    let found = host_problems(&shipped_pages());
    assert!(found.is_empty(), "{found:#?}");
}

// ---------------------------------------------------------------------------------------------
// The OpenID Connect page's host (R-8)
// ---------------------------------------------------------------------------------------------

fn oidc_problems(page: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !page.contains("sigillr-login.provr.dev") {
        out.push("the page does not name sigillr-login.provr.dev".to_owned());
    }
    if page.contains("login.sigillr.provr.dev") {
        out.push("the page names login.sigillr.provr.dev".to_owned());
    }
    out
}

/// DOC-007 R-8: the OpenID Connect page names the public instance's certificate host,
/// `sigillr-login.provr.dev`, and not the old `login.sigillr.provr.dev`.
#[test]
fn oidc_page_names_the_certificate_host_of_the_public_instance() {
    let fault = "Log in at https://login.sigillr.provr.dev/authorize.\n";
    assert_eq!(oidc_problems(fault).len(), 2, "the old host passes");
    let found = oidc_problems(&read("docs/guide/oidc.md"));
    assert!(found.is_empty(), "{found:#?}");
}

// ---------------------------------------------------------------------------------------------
// The release's items (R-9)
// ---------------------------------------------------------------------------------------------

/// The changelog section headed `## [<version>]`, or, while it does not exist, the newest section
/// with entries (the same reading as `changelog_names_each_released_item`, DEF-024).
fn changelog_section<'a>(log: &'a str, version: &str) -> &'a str {
    let head = format!("\n## [{version}]");
    let cut = |body: &'a str| {
        let end = body[4..].find("\n## [").map_or(body.len(), |i| i + 4);
        &body[..end]
    };
    if let Some(at) = log.find(&head) {
        return cut(&log[at + 1..]);
    }
    let mut rest = log;
    while let Some(at) = rest.find("\n## [") {
        let s = cut(&rest[at + 1..]);
        if s.lines().any(|l| l.starts_with("- ")) {
            return s;
        }
        rest = &rest[at + 1 + s.len()..];
    }
    ""
}

/// The codes of the list missing from the changelog's section of its release.
fn missing_from_changelog(log: &str, version: &str, items: &[String]) -> Vec<String> {
    let section = changelog_section(log, version);
    items
        .iter()
        .filter(|c| !section.contains(&format!("{c})")))
        .cloned()
        .collect()
}

/// Each item's `release` field from the board, where `kanbanr` and the board are present.
fn board_releases() -> Option<BTreeMap<String, Option<String>>> {
    let root = repo_root();
    let present = std::env::var_os("KANBANR_DATA_DIR").is_some()
        || root
            .parent()
            .is_some_and(|p| p.join("sigillr.kanbanr").is_dir());
    if !present {
        return None;
    }
    let out = sigillr_testkit::tool::run_tool(
        Command::new("kanbanr")
            .args(["feature", "list", "--json"])
            .current_dir(&root),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    Some(
        v.as_array()?
            .iter()
            .filter_map(|f| {
                Some((
                    f["code"].as_str()?.to_owned(),
                    f["release"].as_str().map(str::to_owned),
                ))
            })
            .collect(),
    )
}

/// DOC-007 R-9: every code of `release-items.json` is in the changelog's section of its release;
/// with the board present, none belongs to another release.
#[test]
fn release_items_are_the_visible_items_of_the_release() {
    let fault_log = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- A thing (FEAT-001).\n";
    let missing = missing_from_changelog(
        fault_log,
        "9.9.9",
        &["FEAT-001".to_owned(), "FEAT-002".to_owned()],
    );
    assert_eq!(
        missing,
        ["FEAT-002"],
        "a list code missing from the changelog passes"
    );

    let list = json("crates/sigillr-archtest/tests/fixtures/release-items.json");
    let version = list["version"]
        .as_str()
        .filter(|v| !v.is_empty())
        .expect("release-items.json names its release");
    let items = strings(&list, "items");
    assert!(!items.is_empty(), "the list names items");
    let missing = missing_from_changelog(&read("CHANGELOG.md"), version, &items);
    assert!(
        missing.is_empty(),
        "the changelog's section of {version} lacks {missing:?}"
    );

    match board_releases() {
        Some(board) => {
            let want = format!("v{version}");
            let other: Vec<String> = items
                .iter()
                .filter(|c| board.get(*c).and_then(Option::as_deref) != Some(want.as_str()))
                .map(|c| format!("{c}: {:?}", board.get(c)))
                .collect();
            assert!(other.is_empty(), "items of another release: {other:?}");
        }
        None => println!("board not available, the board half skipped"),
    }
}

// ---------------------------------------------------------------------------------------------
// Words (R-10)
// ---------------------------------------------------------------------------------------------

/// The words of a page, by the one rule of DOC-007: words outside fenced code, outside lines
/// holding `{{#include`, outside inline SVG and front matter; a link counts as its text; table
/// separator rows are ignored; a word is a whitespace-separated token holding a letter or digit.
fn words(text: &str) -> usize {
    let mut lines = text.lines().peekable();
    if lines.peek() == Some(&"---") {
        lines.next();
        for l in lines.by_ref() {
            if l == "---" {
                break;
            }
        }
    }
    let (mut fence, mut svg, mut n) = (false, false, 0);
    for line in lines {
        let t = line.trim();
        if t.starts_with("```") {
            fence = !fence;
            continue;
        }
        if fence {
            continue;
        }
        if svg {
            svg = !line.contains("</svg>");
            continue;
        }
        if line.contains("<svg") {
            svg = !line.contains("</svg>");
            continue;
        }
        if line.contains("{{#include") {
            continue;
        }
        if t.starts_with('|') && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ')) {
            continue;
        }
        // Drop each link target, `](...)`, keeping the link's text.
        let mut kept = String::new();
        let mut rest = line;
        while let Some(i) = rest.find("](") {
            kept.push_str(&rest[..i]);
            kept.push(' ');
            rest = rest[i + 2..]
                .find(')')
                .map_or("", |e| &rest[i + 2 + e + 1..]);
        }
        kept.push_str(rest);
        n += kept
            .split_whitespace()
            .filter(|w| w.chars().any(char::is_alphanumeric))
            .count();
    }
    n
}

/// `fixtures/guide-words.json`: each edited page's words when the item started and its allowance,
/// and the guide's total then.
struct Budget {
    pages: BTreeMap<String, (usize, usize)>,
    total: usize,
    growth: usize,
}

fn budget() -> Budget {
    let v = json("crates/sigillr-archtest/tests/fixtures/guide-words.json");
    let n = |x: &serde_json::Value, k: &str| {
        usize::try_from(x[k].as_u64().unwrap_or_else(|| panic!("`{k}` is a count"))).expect("fits")
    };
    let pages = v["pages"]
        .as_object()
        .expect("`pages` is an object")
        .iter()
        .map(|(name, p)| {
            assert!(
                p["reason"].as_str().is_some_and(|r| !r.is_empty()),
                "{name} has a reason"
            );
            (name.clone(), (n(p, "words"), n(p, "allowance")))
        })
        .collect();
    Budget {
        pages,
        total: n(&v, "guide_total"),
        growth: n(&v, "guide_growth_max"),
    }
}

/// Each page over its baseline plus allowance, and the guide's net growth over its limit. `now`
/// holds the README and every guide page but the release notes and `SUMMARY.md`.
fn growth_problems(now: &BTreeMap<String, usize>, b: &Budget) -> Vec<String> {
    let mut out = Vec::new();
    for (page, (base, allowance)) in &b.pages {
        match now.get(page) {
            Some(&n) if n > base + allowance => {
                out.push(format!("{page} has {n} words, over {base} + {allowance}"))
            }
            Some(_) => {}
            None => out.push(format!("{page} is gone")),
        }
    }
    let total: usize = now
        .iter()
        .filter(|(p, _)| p.as_str() != "README.md")
        .map(|(_, n)| n)
        .sum();
    if total > b.total + b.growth {
        out.push(format!(
            "the guide has {total} words, over {} + {}",
            b.total, b.growth
        ));
    }
    out
}

/// DOC-007 R-10: each page this item edits stays at or below its words when the item started plus
/// its allowance, and the guide as a whole grows by at most 800 words (the landing page keeps its
/// own limit, `landing_page_is_at_most_250_words`).
#[test]
fn edited_pages_do_not_grow() {
    // The rule, on a sample: code, the include, the separator row and the link target are skipped.
    let sample = "---\ntitle: x\n---\n# A page\n\nOne [two](three.md) four.\n\n```sh\nnot counted\n```\n{{#include x.txt}}\n| a | b |\n|---|---|\n| c | d |\n";
    assert_eq!(words(sample), 2 + 3 + 2 + 2, "the counting rule");

    let b = budget();
    let mut now: BTreeMap<String, usize> = BTreeMap::new();
    for (name, text) in shipped_pages() {
        if name != "SUMMARY.md" {
            now.insert(name, words(&text));
        }
    }

    // The fault, once: a page over its allowance.
    let (page, (base, allowance)) = b.pages.iter().next().expect("the budget lists pages");
    let mut over = now.clone();
    over.insert(page.clone(), base + allowance + 1);
    assert!(
        growth_problems(&over, &b)
            .iter()
            .any(|p| p.starts_with(page.as_str())),
        "a page over its allowance passes"
    );

    let found = growth_problems(&now, &b);
    assert!(found.is_empty(), "{found:#?}\nnow: {now:#?}");
}

// ---------------------------------------------------------------------------------------------
// Personal data and board links (R-11)
// ---------------------------------------------------------------------------------------------

/// DOC-007 R-11: the README, the pages this item edits, the landing page, the snippet and the
/// diagrams hold no email address.
#[test]
fn new_pages_text_has_no_email_address() {
    assert!(has_email("Write to someone@example.org for help."));
    assert!(has_email("<svg><text>alex.doe@mail.example</text></svg>"));
    assert!(!has_email("ssh-keygen -Y sign -n sigillr; @ alone"));
    assert!(!has_email(
        "Types (`sk-ssh-ed25519@openssh.com`) and `name@domain`."
    ));
    assert!(!has_email(
        "```sh\ndocker pull ghcr.io/x/y@sha256:abc\n```\n"
    ));
    assert!(!has_email(
        "Pull oci://ghcr.io/x/y@sha256:abc or postgres://u:p@host.example/db."
    ));

    let mut texts: Vec<(String, String)> = budget()
        .pages
        .keys()
        .map(|p| {
            let rel = if p == "README.md" {
                p.clone()
            } else {
                format!("docs/guide/{p}")
            };
            (rel.clone(), read(&rel))
        })
        .collect();
    for rel in ["docs/guide/introduction.md", SNIPPET] {
        texts.push((rel.to_owned(), read(rel)));
    }
    let dir = repo_root().join("docs/guide/diagrams");
    for e in std::fs::read_dir(&dir).expect("diagrams folder") {
        let path = e.expect("entry").path();
        if path.extension().is_some_and(|x| x == "svg") {
            let text = std::fs::read_to_string(&path).expect("diagram");
            texts.push((path.display().to_string(), text));
        }
    }
    let bad: Vec<&String> = texts
        .iter()
        .filter(|(_, t)| has_email(t))
        .map(|(n, _)| n)
        .collect();
    assert!(bad.is_empty(), "these hold an email address: {bad:?}");
}

/// The shipped texts that link the board's pages (`/p/sigillr/`).
fn board_link_problems(pages: &[(String, String)]) -> Vec<String> {
    pages
        .iter()
        .filter(|(_, t)| t.contains("/p/sigillr/"))
        .map(|(n, _)| n.clone())
        .collect()
}

/// DOC-007 R-11: no board link in the README, any guide page (release notes included) or the
/// snippet: shipped text names an item by its bare code.
#[test]
fn shipped_text_has_no_board_link() {
    let fault = vec![(
        "keys.md".to_owned(),
        "See [FTR-018](/p/sigillr/feature/FTR-018).\n".to_owned(),
    )];
    assert_eq!(
        board_link_problems(&fault),
        ["keys.md"],
        "a board link passes"
    );

    let mut pages = shipped_pages();
    pages.push((SNIPPET.to_owned(), read(SNIPPET)));
    let notes = repo_root().join("docs/guide/releases");
    for e in std::fs::read_dir(&notes).expect("release notes folder") {
        let path = e.expect("entry").path();
        if path.extension().is_some_and(|x| x == "md") {
            let text = std::fs::read_to_string(&path).expect("notes page");
            pages.push((path.display().to_string(), text));
        }
    }
    let found = board_link_problems(&pages);
    assert!(found.is_empty(), "these link the board: {found:?}");
}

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
        "crates/sigillr-archtest/tests/all/fixtures/unreleased-features.json",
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

// ---- FTR-036: membership at a trusted time ----

/// FTR-036 R-14: the verifier's guide names the three membership questions, the three trusted
/// time sources with how to produce each for a commit, the reasons and the effective time of a
/// removal, and the verify-commit options.
#[test]
fn guide_names_three_membership_questions() {
    let page = read("docs/guide/verifying-git-commits.md");
    let text = prose(&page);
    for want in [
        "**Member now**",
        "**Member at a trusted time**",
        "**Authorised by delegation**",
        "never from the commit's own date",
        "RFC 3161",
        "Sigstore",
        "forge",
        "for cause",
        "no TSA root or log key is built in",
        "TSA certificate\nrevocation is not checked",
    ] {
        assert!(
            text.contains(want),
            "verifying-git-commits.md says `{want}`"
        );
    }
    for produce in [
        "git cat-file commit HEAD > commit.bin",
        "openssl ts -query -data commit.bin",
        "cosign sign-blob --bundle",
        "ssh-keygen -Y sign -n sigillr-forge-time",
    ] {
        assert!(page.contains(produce), "the page shows `{produce}`");
    }
    let orgs = prose(&read("docs/guide/organisations.md"));
    for reason in [
        "removed, left the organisation, identity ended, or\nremoved for cause",
        "stops vouching",
    ] {
        assert!(orgs.contains(reason), "organisations.md says `{reason}`");
    }
    let client = read("docs/guide/client-library.md");
    for item in ["member_now", "member_at", "TrustedTime", "trusted-time"] {
        assert!(client.contains(item), "client-library.md names `{item}`");
    }
}

/// The long options `sigillr verify-commit` takes, read from its argument structs.
fn verify_commit_options() -> Vec<String> {
    let mut out = Vec::new();
    for file in [
        "crates/sigillr/src/cmd/verify_commit.rs",
        "crates/sigillr/src/registry_client.rs",
    ] {
        let src = read(file);
        let mut pending = false;
        for line in src.lines().map(str::trim) {
            if line.starts_with("#[arg(long") {
                pending = true;
            } else if pending && line.starts_with("pub ") {
                let name = line[4..].split(':').next().unwrap_or_default().trim();
                out.push(format!("--{}", name.replace('_', "-")));
                pending = false;
            }
        }
    }
    out
}

/// The problems of one `sigillr verify-commit` line against `options` and the option rules.
fn verify_commit_line_problems(line: &str, options: &[String]) -> Vec<String> {
    let flags: Vec<&str> = line
        .split_whitespace()
        .filter(|t| t.starts_with("--"))
        .map(|t| t.split('=').next().unwrap_or(t))
        .collect();
    let mut out: Vec<String> = flags
        .iter()
        .filter(|f| !options.iter().any(|o| o == *f))
        .map(|f| format!("unknown option {f}"))
        .collect();
    let has = |f: &str| flags.contains(&f);
    let times = ["--timestamp", "--sigstore-bundle", "--forge-attestation"];
    let n = times.iter().filter(|t| has(t)).count();
    if n > 0 && !has("--org") {
        out.push("a trusted time without --org".into());
    }
    if n > 1 {
        out.push("more than one trusted time".into());
    }
    if has("--forge-attestation") != has("--forge-signature") {
        out.push("--forge-attestation and --forge-signature go together".into());
    }
    out
}

/// FTR-036 R-14: every `sigillr verify-commit` example in the guide uses only options the
/// command has, and the trusted-time options as the command requires them.
#[test]
fn guide_verify_commit_org_examples_parse() {
    let options = verify_commit_options();
    for o in [
        "--org",
        "--timestamp",
        "--sigstore-bundle",
        "--forge-attestation",
        "--forge-signature",
        "--tsa-roots",
        "--rekor-key",
        "--at-commit-date",
        "--json",
        "--mirror",
    ] {
        assert!(options.iter().any(|x| x == o), "verify-commit has {o}");
    }
    // The fault, once: an unknown option and a time without --org.
    assert_eq!(
        verify_commit_line_problems(
            "sigillr verify-commit HEAD --timestamp t.tsr --nope",
            &options
        )
        .len(),
        2
    );
    let mut checked = 0;
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/guide");
    for entry in std::fs::read_dir(&dir).expect("docs/guide") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("md") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("page");
        let mut in_fence = false;
        for line in text.lines() {
            if line.trim_start().starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            let Some(at) = line.find("sigillr verify-commit") else {
                continue;
            };
            if !in_fence {
                continue;
            }
            let problems = verify_commit_line_problems(&line[at..], &options);
            assert!(
                problems.is_empty(),
                "{}: `{line}`: {problems:?}",
                path.display()
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 5,
        "the guide shows verify-commit examples ({checked})"
    );
}

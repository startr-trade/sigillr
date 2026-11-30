//! The "Register in five minutes" page (DOC-005): five steps in order, commands that match the
//! registering page, and no email address or private key. No network.

use sigillr_archtest::read;

const PAGE: &str = "docs/guide/register-in-five-minutes.md";

/// DOC-005 R-1: the page's headings are the five steps, in order, and the summary lists it.
#[test]
fn register_page_has_five_steps_in_order() {
    let page = read(PAGE);
    let mut in_fence = false;
    let mut headings = Vec::new();
    for line in page.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence && let Some(h) = line.strip_prefix("## ") {
            headings.push(h.to_owned());
        }
    }
    let steps = [
        "1. Make a certificate",
        "2. Load it into your browser",
        "3. Sign up",
        "4. Check your account",
        "5. Look yourself up",
    ];
    assert!(
        headings.len() >= steps.len(),
        "the page has its headings: {headings:?}"
    );
    for (h, s) in headings.iter().zip(steps) {
        assert!(h.starts_with(s), "heading `{h}` should start with `{s}`");
    }
    assert!(page.starts_with("# Register in five minutes"));
    assert!(
        read("docs/guide/SUMMARY.md").contains("(register-in-five-minutes.md)"),
        "the page is in SUMMARY.md"
    );
}

/// DOC-005 R-1: the two key and certificate commands are those of the registering page.
#[test]
fn register_page_commands_match_the_registering_page() {
    let page = read(PAGE);
    let registering = read("docs/guide/registering.md");
    let commands: Vec<&str> = page
        .lines()
        .filter(|l| l.starts_with("openssl "))
        .take(3)
        .collect();
    assert_eq!(commands.len(), 3, "step 1 has three openssl commands");
    for line in &commands[..2] {
        assert!(
            registering.lines().any(|l| l == *line),
            "registering.md has the line `{line}`"
        );
    }
    assert!(
        commands[2].starts_with("openssl pkcs12 -export -inkey client.key -in client.crt"),
        "the third command packs the key and certificate"
    );
}

/// DOC-005 R-5: no email address and no private key in the page, and no user_id outside the
/// pseudonyms the guide uses.
#[test]
fn register_page_has_no_email_address_or_private_key() {
    let page = read(PAGE);
    let b = page.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    assert!(
        !(1..b.len() - 1).any(|i| b[i] == b'@' && word(b[i - 1]) && word(b[i + 1])),
        "the page holds an email address"
    );
    for s in [
        "BEGIN PRIVATE KEY",
        "BEGIN EC PRIVATE KEY",
        "BEGIN ENCRYPTED",
    ] {
        assert!(!page.contains(s), "the page holds `{s}`");
    }
    for allowed in ["qs-3f9a1c2e", "demo-seal", "shot-seal"] {
        let _ = allowed; // user_ids the page may show
    }
    let known = ["qs-3f9a1c2e", "demo-seal", "shot-seal"];
    for word in page.split(|c: char| !(c.is_alphanumeric() || c == '-')) {
        let looks_like_id = (word.starts_with("qs-") || word.ends_with("-seal")) && word.len() > 3;
        assert!(
            !looks_like_id || known.contains(&word),
            "unexpected user_id `{word}`"
        );
    }
}

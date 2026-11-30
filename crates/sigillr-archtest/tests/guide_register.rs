//! The "Register in five minutes" page (DOC-005): five steps in order, commands that match the
//! registering page, and no email address or private key. No network.

use sigillr_archtest::read;

const PAGE: &str = "docs/guide/register-in-five-minutes.md";

/// The five steps, as the page's `##` headings must start, in order.
const STEPS: [&str; 5] = [
    "1. Make a certificate",
    "2. Load it into your browser",
    "3. Sign up",
    "4. Check your account",
    "5. Look yourself up",
];

/// What is wrong with the page's headings: its first `##` headings are the five steps, in order,
/// so a box (DOC-007) sits above the first heading and never under a heading of its own.
fn five_steps_problems(page: &str) -> Vec<String> {
    let mut in_fence = false;
    let mut headings = Vec::new();
    for line in page.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
        } else if !in_fence && let Some(h) = line.strip_prefix("## ") {
            headings.push(h.to_owned());
        }
    }
    let mut out = Vec::new();
    if !page.starts_with("# Register in five minutes") {
        out.push("the page's title is not `Register in five minutes`".to_owned());
    }
    if headings.len() < STEPS.len() {
        out.push(format!("the page has too few headings: {headings:?}"));
    }
    for (h, s) in headings.iter().zip(STEPS) {
        if !h.starts_with(s) {
            out.push(format!("heading `{h}` should start with `{s}`"));
        }
    }
    out
}

/// DOC-005 R-1: the page's headings are the five steps, in order, and the summary lists it.
#[test]
fn register_page_has_five_steps_in_order() {
    // The fault, once (DOC-007): the six-row box placed under a heading of its own.
    let fault = "# Register in five minutes\n\n## At a glance\n\n| | |\n|---|---|\n| **Who** | you |\n\n## 1. Make a certificate\n\n## 2. Load it into your browser\n\n## 3. Sign up\n\n## 4. Check your account\n\n## 5. Look yourself up\n";
    assert!(
        !five_steps_problems(fault).is_empty(),
        "a box under a heading passes"
    );
    let found = five_steps_problems(&read(PAGE));
    assert!(found.is_empty(), "{found:#?}");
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
    let known = ["qs-3f9a1c2e", "demo-seal", "shot-seal"];
    for word in page.split(|c: char| !(c.is_alphanumeric() || c == '-')) {
        let looks_like_id = (word.starts_with("qs-") || word.ends_with("-seal")) && word.len() > 3;
        assert!(
            !looks_like_id || known.contains(&word),
            "unexpected user_id `{word}`"
        );
    }
}

/// The three screenshots on the page: made by the screenshot tool (FTR-021), so they sit in its folder.
const SHOTS: [&str; 3] = [
    "sign-up-1280.png",
    "permanence-notice-1280.png",
    "account-1280.png",
];

fn guide_path(rel: &str) -> std::path::PathBuf {
    sigillr_archtest::repo_root().join("docs/guide").join(rel)
}

/// DOC-005 R-2: the three screenshots are PNG, 1280 pixels wide, at most 200 kilobytes, listed in the
/// screenshot tool's manifest, and each is used on the page with an alt text. Until the tool has made
/// them and no figure points at them, the test passes and says so; any partial set, or a figure
/// without its file, fails. (The browser's certificate prompt cannot be captured: the page has a
/// sentence instead.)
#[test]
fn register_page_screenshots_exist_with_alt_text_and_size() {
    let page = read(PAGE);
    let present = SHOTS
        .iter()
        .filter(|f| guide_path(&format!("images/screens/{f}")).exists())
        .count();
    let referenced = page.contains("images/screens/");
    if present == 0 && !referenced {
        eprintln!("media not present");
        return;
    }
    let manifest = read("docs/guide/images/screens/manifest.json");
    for name in SHOTS {
        let path = guide_path(&format!("images/screens/{name}"));
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{name} is missing: {e}"));
        assert!(
            bytes.len() <= 204_800,
            "{name} is {} bytes, over 200 KB",
            bytes.len()
        );
        assert!(
            bytes.len() > 24 && bytes[..8] == [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
            "{name} is a PNG"
        );
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        assert_eq!(width, 1280, "{name} is 1280 pixels wide");
        assert!(
            manifest.contains(&format!("\"file\": \"{name}\"")),
            "{name} is not in the screenshot manifest"
        );
        let target = format!("](images/screens/{name})");
        let line = page
            .lines()
            .find(|l| l.contains(&target))
            .unwrap_or_else(|| panic!("the page shows {name}"));
        let alt = line
            .split("![")
            .nth(1)
            .and_then(|a| a.split("](").next())
            .unwrap_or_default();
        let n = alt.chars().count();
        assert!(
            (20..=160).contains(&n),
            "{name}: alt text has {n} characters, not 20 to 160"
        );
    }
    assert!(
        page.contains("certificate prompt") || page.contains("asks which certificate"),
        "the page says what the certificate prompt looks like"
    );
}

/// DOC-005 R-3: the recording is at most 3 MiB, has a poster and WebVTT captions, and the landing
/// page and the quickstart page embed it with both. Passes, saying so, while no file exists and no
/// page points at one.
#[test]
fn quickstart_recording_is_embedded_with_captions_and_size() {
    let pages = [
        ("introduction.md", read("docs/guide/introduction.md")),
        ("quickstart.md", read("docs/guide/quickstart.md")),
    ];
    let files = [
        "media/quickstart.webm",
        "media/quickstart.vtt",
        "media/quickstart-poster.png",
    ];
    let present = files.iter().filter(|f| guide_path(f).exists()).count();
    let referenced = pages.iter().any(|(_, t)| t.contains("media/quickstart"));
    if present == 0 && !referenced {
        eprintln!("media not present");
        return;
    }
    let video = std::fs::metadata(guide_path(files[0])).expect("quickstart.webm exists");
    assert!(video.len() <= 3_145_728, "the recording is over 3 MiB");
    let vtt = std::fs::read_to_string(guide_path(files[1])).expect("quickstart.vtt exists");
    assert!(vtt.starts_with("WEBVTT"), "the captions are WebVTT");
    let poster = std::fs::metadata(guide_path(files[2])).expect("the poster exists");
    assert!(poster.len() <= 150_000, "the poster is over 150 000 bytes");
    for (name, text) in &pages {
        assert!(text.contains("<video"), "{name} embeds the video");
        assert!(
            text.contains("poster=\"media/quickstart-poster.png\""),
            "{name} names the poster"
        );
        assert!(
            text.contains("src=\"media/quickstart.webm\""),
            "{name} names the recording"
        );
        assert!(
            text.contains("<track kind=\"captions\" src=\"media/quickstart.vtt\""),
            "{name} names the captions"
        );
    }
}

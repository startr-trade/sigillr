//! The user guide (FEAT-005): every page and link resolves, and mdBook builds it.

use sigillr_archtest::{read, repo_root};
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "instance.rs"]
mod instance;

fn markdown_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read guide dir") {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            markdown_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
}

/// Targets of `](target)` links and images in `text`.
fn link_targets(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("](") {
        rest = &rest[i + 2..];
        if let Some(j) = rest.find(')') {
            out.push(rest[..j].trim().to_string());
            rest = &rest[j..];
        }
    }
    out
}

fn is_external(t: &str) -> bool {
    t.contains("://") || t.starts_with("mailto:") || t.starts_with('#') || t.is_empty()
}

#[test]
fn mdbook_builds_without_broken_links() {
    let guide = repo_root().join("docs").join("guide");

    // Every page in SUMMARY.md exists.
    let summary = read("docs/guide/SUMMARY.md");
    for t in link_targets(&summary) {
        if !is_external(&t) {
            assert!(
                guide.join(&t).is_file(),
                "SUMMARY.md lists {t}, which does not exist"
            );
        }
    }

    // Every relative link and image in every page resolves.
    let mut pages = Vec::new();
    markdown_files(&guide, &mut pages);
    assert!(!pages.is_empty(), "no pages under docs/guide");
    for page in &pages {
        let text = std::fs::read_to_string(page).expect("read page");
        let base = page.parent().expect("page has a parent");
        for t in link_targets(&text) {
            if is_external(&t) {
                continue;
            }
            let file = t.split('#').next().unwrap_or("");
            if file.is_empty() {
                continue;
            }
            assert!(
                base.join(file).exists(),
                "{} links to {t}, which does not resolve",
                page.display()
            );
        }
    }

    // The book builds, when mdbook is available (required in CI).
    let dest = std::env::temp_dir().join(format!("sigillr-guide-{}", std::process::id()));
    match sigillr_testkit::tool::run_tool(
        Command::new("mdbook")
            .arg("build")
            .arg(&guide)
            .arg("--dest-dir")
            .arg(&dest),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    ) {
        Ok(out) => {
            let _ = std::fs::remove_dir_all(&dest);
            assert!(
                out.status.success(),
                "mdbook build failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Err(e) => assert!(
            std::env::var_os("SIGILLR_REQUIRE_MDBOOK").is_none(),
            "mdbook not found but SIGILLR_REQUIRE_MDBOOK is set: {e}"
        ),
    }
}

/// The release notes pages kanbanr writes, `docs/guide/releases/v<version>.md`, by file name.
fn release_notes_pages() -> Vec<String> {
    let dir = repo_root().join("docs/guide/releases");
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .expect("releases dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('v') && n.ends_with(".md"))
        .collect();
    out.sort();
    out
}

/// DEF-006 R-1. Every release notes page is in SUMMARY.md (so mdBook publishes it) and on the index.
#[test]
fn release_notes_pages_are_listed() {
    let summary = link_targets(&read("docs/guide/SUMMARY.md"));
    let index = link_targets(&read("docs/guide/releases/README.md"));
    for page in release_notes_pages() {
        assert!(
            summary.contains(&format!("releases/{page}")),
            "SUMMARY.md does not list releases/{page}"
        );
        assert!(
            index.contains(&page),
            "releases/README.md does not list {page}"
        );
    }
}

/// DEF-006 R-2. Once a release exists, the index does not say there is none.
#[test]
fn release_index_has_no_stale_text() {
    if release_notes_pages().is_empty() {
        return;
    }
    let index = read("docs/guide/releases/README.md");
    assert!(
        !index.contains("no release yet"),
        "releases/README.md still says there is no release yet"
    );
}

/// FEAT-048 R-3: the guide's "Use" part links the page on reporting and appeals.
#[test]
fn guide_lists_reporting_page() {
    let summary = read("docs/guide/SUMMARY.md");
    let use_part = summary
        .split("\n# ")
        .find(|part| part.starts_with("Use"))
        .expect("SUMMARY.md has a \"Use\" part");
    assert!(
        link_targets(use_part).iter().any(|t| t == "reporting.md"),
        "the \"Use\" part of SUMMARY.md does not link reporting.md"
    );
    let page = read("docs/guide/reporting.md");
    assert!(page.starts_with("# Reporting and appeals"));
    for must in ["/report", "/appeal", "token", "sigillr moderation"] {
        assert!(page.contains(must), "reporting.md does not mention {must}");
    }
}

/// FEAT-036 R-1: the guide's "Use" part links the page on disabling an identity, after the one
/// on recovery, and the page says how to start, what happens and how to cancel.
#[test]
fn guide_has_disable_page() {
    let summary = read("docs/guide/SUMMARY.md");
    let use_part = summary
        .split("\n# ")
        .find(|part| part.starts_with("Use"))
        .expect("SUMMARY.md has a \"Use\" part");
    let targets = link_targets(use_part);
    let at = |t: &str| targets.iter().position(|x| x == t);
    let (recovery, disable) = (at("recovery.md"), at("disable.md"));
    assert!(
        disable.is_some(),
        "the \"Use\" part of SUMMARY.md does not link disable.md"
    );
    assert!(recovery < disable, "disable.md comes after recovery.md");
    let page = read("docs/guide/disable.md");
    assert!(page.starts_with("# Disabling your identity"));
    for must in [
        "## What happens",
        "## Cancelling",
        "**Disable this\nidentity**",
        "`pending_disable`",
        "never given to anyone else",
        "public history",
        "recovery codes",
    ] {
        assert!(page.contains(must), "disable.md does not say {must:?}");
    }
}

/// FEAT-042 R-1. The guide page Interoperability has a section `did:web` and `SUMMARY.md` links
/// the page once.
#[test]
fn guide_has_did_web_section() {
    let summary = read("docs/guide/SUMMARY.md");
    let links = link_targets(&summary)
        .into_iter()
        .filter(|t| t == "interoperability.md")
        .count();
    assert_eq!(
        links, 1,
        "SUMMARY.md links interoperability.md {links} times"
    );
    let page = read("docs/guide/interoperability.md");
    assert!(
        page.lines().any(|l| l.trim() == "## did:web"),
        "interoperability.md has no heading did:web"
    );
    for must in ["did:web:", "/did.json", "JsonWebKey2020", "assertionMethod"] {
        assert!(
            page.contains(must),
            "interoperability.md does not mention {must}"
        );
    }
}

/// FEAT-044 R-1. The guide page Interoperability has a section "Your Nostr name" that names the
/// route, says the name is identification, not verification, and repeats the permanence.
#[test]
fn guide_has_nostr_section() {
    let page = read("docs/guide/interoperability.md");
    assert!(
        page.lines().any(|l| l.trim() == "## Your Nostr name"),
        "interoperability.md has no heading Your Nostr name"
    );
    for must in [
        "/.well-known/nostr.json?name=",
        "npub",
        "identification, not verification",
        "history",
        "off until you turn it on",
    ] {
        assert!(
            page.contains(must),
            "interoperability.md does not mention {must}"
        );
    }
}

/// DEF-027 R-9. The running page says what a deployment on Kubernetes must provide (a table that
/// names PostgreSQL, the registry volume, the TLS certificates, the load balancer, the Transit
/// engine, the audit bucket and the OTLP collector), what the Transit engine needs (a derived
/// key, given to the module as `transit_addr`), and the index build's duration at 100,000 and
/// 1,000,000 identities.
#[test]
fn guide_running_page_names_what_kubernetes_must_provide() {
    let page = read("docs/guide/running.md");
    let section = |heading: &str| -> String {
        let start = page
            .find(&format!("\n### {heading}\n"))
            .unwrap_or_else(|| panic!("running.md lacks the heading \"{heading}\""));
        let body = &page[start + heading.len() + 6..];
        body[..body.find("\n#").unwrap_or(body.len())].to_string()
    };
    let provide = section("What the cluster must provide");
    for what in [
        "PostgreSQL",
        "registry",
        "TLS certificates",
        "load balancer",
        "Transit engine",
        "bucket",
        "OTLP collector",
    ] {
        assert!(
            provide
                .lines()
                .any(|l| l.starts_with('|') && l.contains(what)),
            "the requirements table does not name {what}"
        );
    }
    let transit = section("The Transit engine");
    for needle in ["derived=true", "transit_addr"] {
        assert!(
            transit.contains(needle),
            "The Transit engine lacks `{needle}`"
        );
    }
    for figure in ["100,000 identities", "1,000,000"] {
        assert!(
            page.contains(figure),
            "running.md does not state the index build at {figure}"
        );
    }
}

/// FTR-026 R-5. The running page's "The audit store in the namespace" says what the store
/// protects against and what it does not (it is as safe as the cluster's disks and
/// administrators), how to turn it on and make its Secret, `init-bucket`, the reclaim policy,
/// backups and `df -i`, and links the auditing page; the auditing page's "The bucket" names
/// `init-bucket` and no longer says the platform provisions the bucket alone.
#[test]
fn guide_audit_store_says_what_it_protects() {
    let page = read("docs/guide/running.md");
    let heading = "\n### The audit store in the namespace\n";
    let start = page
        .find(heading)
        .expect("running.md lacks \"The audit store in the namespace\"");
    let body = &page[start + heading.len()..];
    let section = &body[..body
        .find("\n### ")
        .or_else(|| body.find("\n## "))
        .unwrap_or(body.len())];
    for needle in [
        "protects against",
        "does not protect against",
        "as safe as the cluster's disks and\nadministrators",
        "audit_store = true",
        "sigillr-audit-store",
        "init-bucket",
        "Retain",
        "df -i",
        "backup",
        "(auditing.md)",
    ] {
        let flat = section.replace('\n', " ");
        assert!(
            section.contains(needle) || flat.contains(&needle.replace('\n', " ")),
            "the audit store section lacks `{needle}`"
        );
    }

    let auditing = read("docs/guide/auditing.md");
    let start = auditing
        .find("\n### The bucket\n")
        .expect("auditing.md has \"The bucket\"");
    let rest = &auditing[start + 1..];
    let bucket = &rest[..rest[4..].find("\n### ").map_or(rest.len(), |i| i + 4)];
    assert!(
        bucket.contains("init-bucket"),
        "The bucket names init-bucket"
    );
    let (_, op) = instance::public_instance();
    let mut op = op.chars();
    let op: String = op
        .next()
        .map(|c| c.to_uppercase().chain(op).collect())
        .unwrap_or_default();
    let sentence = format!("{op}'s platform provisions the bucket.");
    assert!(
        !bucket.contains(&sentence),
        "The bucket no longer says the platform provisions it alone"
    );
}

/// FEAT-046 R-1: the guide's "Use" part links the page on organisations, which says how one
/// registers (with an invite code), who administers it, and what accepting publishes.
#[test]
fn guide_lists_organisations_page() {
    let summary = read("docs/guide/SUMMARY.md");
    let use_part = summary
        .split("\n# ")
        .find(|part| part.starts_with("Use"))
        .expect("SUMMARY.md has a \"Use\" part");
    assert!(
        link_targets(use_part)
            .iter()
            .any(|t| t == "organisations.md"),
        "the \"Use\" part of SUMMARY.md does not link organisations.md"
    );
    let page = read("docs/guide/organisations.md");
    assert!(page.starts_with("# Organisations"));
    for must in ["invite code", "admin", "Accepting publishes", "/o/"] {
        assert!(
            page.contains(must),
            "organisations.md does not mention {must}"
        );
    }
}

/// FEAT-047 R-1: the guide's "Use" part links the Directory page, which says how to browse, how
/// search matches, where icons come from and who is listed.
#[test]
fn guide_lists_directory_page() {
    let summary = read("docs/guide/SUMMARY.md");
    let use_part = summary
        .split("\n# ")
        .find(|part| part.starts_with("Use"))
        .expect("SUMMARY.md has a \"Use\" part");
    assert!(
        link_targets(use_part).iter().any(|t| t == "directory.md"),
        "the \"Use\" part of SUMMARY.md does not link directory.md"
    );
    let page = read("docs/guide/directory.md");
    assert!(page.starts_with("# Directory"));
    for must in [
        "/directory",
        "/search",
        "starting with",
        "/icons/v1/",
        "profile page",
        "active",
    ] {
        assert!(page.contains(must), "directory.md does not mention {must}");
    }
}

/// The HTML and SVG elements the guide may write as tags.
const GUIDE_ELEMENTS: &[&str] = &[
    "a",
    "abbr",
    "b",
    "blockquote",
    "br",
    "circle",
    "code",
    "dd",
    "defs",
    "desc",
    "details",
    "div",
    "dl",
    "dt",
    "ellipse",
    "em",
    "figcaption",
    "figure",
    "g",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hr",
    "i",
    "img",
    "kbd",
    "li",
    "line",
    "lineargradient",
    "marker",
    "ol",
    "p",
    "path",
    "picture",
    "polygon",
    "polyline",
    "pre",
    "rect",
    "s",
    "small",
    "source",
    "span",
    "stop",
    "strong",
    "style",
    "sub",
    "summary",
    "sup",
    "svg",
    "symbol",
    "table",
    "tbody",
    "td",
    "text",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "tspan",
    "u",
    "ul",
    "use",
    "video",
];

/// `text` with fenced blocks and code spans removed. A code span opens with a run of backticks
/// and closes at the next run of the same length, on the same line or a later one (CommonMark).
fn outside_code(text: &str) -> String {
    let mut prose = String::new();
    let mut fenced = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            fenced = !fenced;
            prose.push('\n');
            continue;
        }
        if !fenced {
            prose.push_str(line);
        }
        prose.push('\n');
    }
    let b = prose.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'`' {
            let start = i;
            while i < b.len() && b[i] != b'`' {
                i += 1;
            }
            out.push_str(&prose[start..i]);
            continue;
        }
        let run = b[i..].iter().take_while(|c| **c == b'`').count();
        let mut j = i + run;
        let mut close = None;
        while j < b.len() {
            if b[j] == b'`' {
                let r = b[j..].iter().take_while(|c| **c == b'`').count();
                if r == run {
                    close = Some(j + r);
                    break;
                }
                j += r;
            } else {
                j += 1;
            }
        }
        match close {
            Some(end) => i = end,
            None => {
                out.push_str(&prose[i..i + run]);
                i += run;
            }
        }
    }
    out
}

/// The `<name` tags of `text` outside code whose name is not one of [`GUIDE_ELEMENTS`].
fn placeholders_outside_code(text: &str) -> Vec<String> {
    let prose = outside_code(text);
    let mut out = Vec::new();
    let mut rest = prose.as_str();
    while let Some(i) = rest.find('<') {
        rest = &rest[i + 1..];
        let rest_no_slash = rest.strip_prefix('/').unwrap_or(rest);
        let name: String = rest_no_slash
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            .collect();
        let next = rest_no_slash[name.len()..].chars().next();
        let is_tag = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && matches!(next, Some(c) if c.is_whitespace() || c == '>' || c == '/');
        if is_tag && !GUIDE_ELEMENTS.contains(&name.to_ascii_lowercase().as_str()) {
            out.push(format!("<{name}>"));
        }
    }
    out
}

/// DOC-015 R-1: no guide page, release notes included, has a `<placeholder>` outside a fenced
/// block or a code span, where mdBook would take it for an HTML tag and drop it.
#[test]
fn guide_has_no_placeholder_outside_code() {
    let mut files = Vec::new();
    markdown_files(&repo_root().join("docs/guide"), &mut files);
    files.retain(|p| !p.components().any(|c| c.as_os_str() == "book"));
    let mut found = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("read page");
        for p in placeholders_outside_code(&text) {
            found.push(format!("{}: {p}", path.display()));
        }
    }
    assert!(found.is_empty(), "placeholders outside code: {found:#?}");

    // The fault, once: the old line fails; the same text in a code span over two lines passes.
    let old = "- each identity under identities/<h0h1>/<h2h3>/<user_id>/ and so on\n";
    assert_eq!(placeholders_outside_code(old).len(), 3);
    let spanned = "the head `<h> does not\ndescend from <r>` here, and <details> is allowed\n";
    assert!(placeholders_outside_code(spanned).is_empty());
}

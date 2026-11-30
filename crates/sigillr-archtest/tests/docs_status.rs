//! README and guide say what works today (DOC-001): the version the README names, the comparison and
//! threat-model pages, the roadmap table and the community templates. No network.

use std::process::Command;

use sigillr_archtest::{read, repo_root};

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
    let entries =
        std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("cannot list {}: {e}", dir.display()));
    entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            parse_version(name.strip_prefix('v')?.strip_suffix(".md")?)
        })
        .max()
        .unwrap_or_else(|| {
            panic!(
                "no release notes v<major>.<minor>.<patch>.md in {}",
                dir.display()
            )
        })
}

/// The text of a `## <heading>` section, up to the next `## `.
fn section(text: &str, heading: &str) -> String {
    let marker = format!("## {heading}");
    let start = text
        .find(&marker)
        .unwrap_or_else(|| panic!("missing `{marker}`"));
    let body = &text[start + marker.len()..];
    let end = body.find("\n## ").unwrap_or(body.len());
    body[..end].to_string()
}

/// One entry of the milestones fixture: code, name, dependencies.
type Milestone = (String, String, Vec<String>);

fn milestones_from_json(text: &str) -> Vec<Milestone> {
    let value: serde_json::Value = serde_json::from_str(text).expect("milestones are JSON");
    let mut out: Vec<Milestone> = value
        .as_array()
        .expect("milestones are a JSON array")
        .iter()
        .map(|m| {
            let field = |k: &str| {
                m[k].as_str()
                    .unwrap_or_else(|| panic!("milestone has `{k}`"))
                    .to_string()
            };
            let deps = m["depends_on"]
                .as_array()
                .expect("milestone has depends_on")
                .iter()
                .map(|d| d.as_str().expect("dependency is a string").to_string())
                .collect();
            (field("code"), field("name"), deps)
        })
        .collect();
    out.sort();
    out
}

fn milestones_fixture() -> Vec<Milestone> {
    milestones_from_json(&read(
        "crates/sigillr-archtest/tests/fixtures/milestones.json",
    ))
}

fn has_date(line: &str) -> bool {
    let b = line.as_bytes();
    b.windows(10).any(|w| {
        w.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        })
    })
}

/// Version-like tokens (`d.d.d`) in text with URLs left out.
fn version_tokens(text: &str) -> Vec<Version> {
    text.split_whitespace()
        .filter(|w| !w.contains("://"))
        .filter_map(|w| parse_version(w.trim_matches(|c: char| !c.is_ascii_digit())))
        .collect()
}

/// A word, matched whole and case-insensitively.
fn has_word(text: &str, word: &str) -> bool {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| w == word)
}

#[test]
fn readme_status_matches_version() {
    let v = released_version();
    let readme = read("README.md");
    let status = section(&readme, "Status");

    let line = format!("Released version: {}", show(v));
    assert!(
        status.lines().any(|l| l == line),
        "Status has a line `{line}`"
    );

    if v != (0, 1, 0) {
        assert!(
            !readme.contains("claims the name"),
            "README still says 0.1.0 claims the name"
        );
    }

    // Only the one roadmap line may speak of plans.
    for l in status.lines() {
        if l.starts_with("Everything else is planned: see [the roadmap](docs/guide/roadmap.md).") {
            continue;
        }
        for word in ["will", "soon", "planned"] {
            assert!(!has_word(l, word), "Status line uses `{word}`: {l}");
        }
    }
    assert!(
        status.contains("Everything else is planned: see [the roadmap](docs/guide/roadmap.md)."),
        "Status points to the roadmap"
    );

    // Every note the release index lists exists, and the README names no newer version.
    let index = read("docs/guide/releases/README.md");
    let notes: Vec<&str> = index
        .split("](")
        .skip(1)
        .filter_map(|s| s.split(')').next())
        .collect();
    assert!(!notes.is_empty(), "the release index lists notes");
    for note in notes {
        assert!(
            repo_root().join("docs/guide/releases").join(note).is_file(),
            "release note {note} exists"
        );
    }
    for t in version_tokens(&readme) {
        assert!(
            t <= v,
            "README names version {} above the released {}",
            show(t),
            show(v)
        );
    }

    // The workspace is at or past the released version.
    let manifest = read("Cargo.toml");
    let workspace = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"'))
        .and_then(parse_version)
        .expect("workspace version");
    assert!(
        workspace >= v,
        "workspace version {} is below the released {}",
        show(workspace),
        show(v)
    );

    // From 0.2.0 the README names the public instance, and claims no uptime.
    if v >= (0, 2, 0) {
        let sentence = "The public instance is run by provr at sigillr.provr.dev.";
        let line = status
            .lines()
            .find(|l| l.contains(sentence))
            .expect("Status names the public instance");
        for word in ["live", "available", "up", "online"] {
            assert!(
                !has_word(line, word),
                "public instance line claims `{word}`"
            );
        }
    }
}

/// The live board's milestones, where `kanbanr` and the board are present.
fn live_milestones() -> Option<Vec<Milestone>> {
    let root = repo_root();
    let board_present = std::env::var_os("KANBANR_DATA_DIR").is_some()
        || root
            .parent()
            .is_some_and(|p| p.join("sigillr.kanbanr").is_dir());
    if !board_present {
        return None;
    }
    let out = Command::new("kanbanr")
        .args(["milestone", "list", "--json"])
        .current_dir(&root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(milestones_from_json(&String::from_utf8(out.stdout).ok()?))
}

fn rows(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.starts_with("| ") && !l.starts_with("| ---") && !l.starts_with("|---"))
        .map(str::to_string)
        .collect()
}

#[test]
fn guide_has_comparison_and_threat_model() {
    let summary = read("docs/guide/SUMMARY.md");
    for page in [
        "comparison.md",
        "threat-model.md",
        "roadmap.md",
        "contributing.md",
    ] {
        assert!(
            summary.contains(&format!("]({page})")),
            "SUMMARY links {page}"
        );
        assert!(
            repo_root().join("docs/guide").join(page).is_file(),
            "{page} exists"
        );
    }

    let comparison = read("docs/guide/comparison.md");
    for heading in [
        "# How Sigillr compares",
        "## What Sigillr is, in one paragraph",
        "## At a glance",
        "## Verifiable-credential identity platforms",
        "## Where Sigillr is different",
        "## Which should I use",
    ] {
        assert!(comparison.contains(heading), "comparison has `{heading}`");
    }
    for tool in [
        "keys.openpgp.org",
        "Keybase",
        "Keyoxide",
        "Sigstore",
        "did:plc",
        "NIP-05",
        "GitHub keys",
        "Gravatar",
        "Sovrin",
        "Trinsic",
        "Spruce",
        "walt.id",
        "Entra Verified ID",
        "EU Digital Identity Wallet",
    ] {
        let row = rows(&comparison)
            .into_iter()
            .find(|l| l.contains(tool))
            .unwrap_or_else(|| panic!("comparison has a row for {tool}"));
        assert!(row.contains("https://"), "{tool}: row has a link");
        assert!(has_date(&row), "{tool}: row has a YYYY-MM-DD date");
    }

    let threat = read("docs/guide/threat-model.md");
    for heading in ["## In scope", "## Out of scope", "## Assets", "## Actors"] {
        assert!(threat.contains(heading), "threat model has `{heading}`");
    }
    let lower = threat.to_lowercase();
    for non_goal in ["certificate authority", "private keys", "personal data"] {
        assert!(
            lower.contains(non_goal),
            "threat model names the non-goal `{non_goal}`"
        );
    }

    // The roadmap table is the fixture, one row per milestone in code order.
    let roadmap = read("docs/guide/roadmap.md");
    let table = roadmap
        .split("<!-- milestones:start -->")
        .nth(1)
        .and_then(|s| s.split("<!-- milestones:end -->").next())
        .expect("roadmap has the milestone markers");
    let found: Vec<&str> = table.lines().filter(|l| l.starts_with("| MS-")).collect();
    let expected: Vec<String> = milestones_fixture()
        .into_iter()
        .map(|(code, name, deps)| {
            let deps = if deps.is_empty() {
                "none".to_string()
            } else {
                deps.join(", ")
            };
            format!("| {code} | {name} | {deps} |")
        })
        .collect();
    assert_eq!(
        found, expected,
        "roadmap table equals the milestones fixture"
    );

    match live_milestones() {
        Some(live) => assert_eq!(
            live,
            milestones_fixture(),
            "fixture equals `kanbanr milestone list --json`"
        ),
        None => println!("board not available, skipped"),
    }
}

#[test]
fn community_templates_present() {
    let security = repo_root().join("SECURITY.md");
    assert!(security.is_file(), "SECURITY.md exists");
    let files = [
        ".github/ISSUE_TEMPLATE/bug_report.md",
        ".github/ISSUE_TEMPLATE/feature_request.md",
        ".github/ISSUE_TEMPLATE/config.yml",
        ".github/pull_request_template.md",
    ];
    for f in files {
        let text = read(f);
        assert!(
            text.contains("SECURITY") || text.contains("security/advisories"),
            "{f} points to security reporting"
        );
        assert!(text.contains("sigillr-board"), "{f} points to the board");
        // A simple email check: `@` followed by a dotted domain.
        for (i, _) in text.match_indices('@') {
            let after: String = text[i + 1..]
                .chars()
                .take_while(|c| !c.is_whitespace())
                .collect();
            assert!(
                !after.contains('.'),
                "{f} holds something like an email address: @{after}"
            );
        }
    }
    for f in &files[..2] {
        assert!(read(f).contains("SECURITY.md"), "{f} names SECURITY.md");
    }
    assert!(
        read(files[3]).contains("SECURITY.md"),
        "PR template names SECURITY.md"
    );
    assert!(
        read(files[2]).contains("blank_issues_enabled: false"),
        "blank issues are off"
    );
}

/// DOC-003 R-1: the README and the introduction say what the release does.
#[test]
fn readme_and_introduction_describe_working_release() {
    let readme = read("README.md");
    assert!(
        readme.contains("https://sigillr.startr.trade"),
        "README links the guide at sigillr.startr.trade"
    );
    assert!(
        !readme.contains("github.io"),
        "README names the old github.io address"
    );
    let status = section(&readme, "Status").to_lowercase();
    let intro = read("docs/guide/introduction.md").to_lowercase();
    for (name, text) in [("README Status", &status), ("introduction", &intro)] {
        for phrase in [
            "does not run yet",
            "project is at its start",
            "is at its start",
        ] {
            assert!(!text.contains(phrase), "{name} says `{phrase}`");
        }
    }
    for word in ["register", "look up", "openid connect"] {
        assert!(status.contains(word), "Status names `{word}`");
    }
    assert!(
        readme.contains("The public instance is run by provr at sigillr.provr.dev."),
        "README has the public-instance sentence"
    );
}

/// The newest section of the changelog that holds at least one entry (a line starting with
/// `- `). The release preparation leaves an empty `## [Unreleased]` above the dated section, and
/// that empty section is skipped (DEF-010).
fn newest_changelog_section_with_entries(log: &str) -> &str {
    let mut rest = log;
    while let Some(at) = rest.find("\n## [") {
        let body = &rest[at + 1..];
        let end = body[4..].find("\n## [").map_or(body.len(), |i| i + 4);
        let section = &body[..end];
        if section.lines().any(|l| l.starts_with("- ")) {
            return section;
        }
        rest = &body[end..];
    }
    panic!("the changelog has a section with entries");
}

/// DEF-010 R-1: an empty Unreleased section is skipped, one with entries is the newest.
#[test]
fn changelog_check_reads_newest_section_with_entries() {
    let prepared = "# Changelog\n\n## [Unreleased]\n\n## [0.2.0] - 2026-11-29\n\n### Added\n\n- A thing (FEAT-001).\n\n## [0.1.0] - 2026-11-22\n\n- Older (FEAT-000).\n";
    let s = newest_changelog_section_with_entries(prepared);
    assert!(s.starts_with("## [0.2.0]"), "the dated section: {s}");
    assert!(s.contains("(FEAT-001)") && !s.contains("(FEAT-000)"));

    let open = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- New (FEAT-002).\n\n## [0.2.0] - 2026-11-29\n\n- A thing (FEAT-001).\n";
    let s = newest_changelog_section_with_entries(open);
    assert!(
        s.starts_with("## [Unreleased]"),
        "the unreleased section: {s}"
    );
    assert!(s.contains("(FEAT-002)") && !s.contains("(FEAT-001)"));
}

/// The changelog section headed `## [<version>]`, if the changelog has one (DEF-024).
fn changelog_section_of<'a>(log: &'a str, version: &str) -> Option<&'a str> {
    let head = format!("\n## [{version}]");
    let at = log.find(&head)?;
    let body = &log[at + 1..];
    let end = body[4..].find("\n## [").map_or(body.len(), |i| i + 4);
    Some(&body[..end])
}

/// DEF-024 R-1: the check reads the section of the release its item list names, and only while
/// that section does not exist yet, the newest section with entries (Unreleased).
#[test]
fn changelog_check_reads_the_listed_release() {
    let log = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- New (FEAT-002).\n\n## [0.2.0] - 2026-11-29\n\n- A thing (FEAT-001).\n\n## [0.1.0] - 2026-11-01\n\n- Old (FEAT-000).\n";
    let s = changelog_section_of(log, "0.2.0").expect("the 0.2.0 section");
    assert!(s.starts_with("## [0.2.0] - 2026-11-29"), "{s}");
    assert!(s.contains("(FEAT-001)") && !s.contains("(FEAT-002)") && !s.contains("(FEAT-000)"));
    assert!(changelog_section_of(log, "0.2.1").is_none());
    let fallback = newest_changelog_section_with_entries(log);
    assert!(fallback.starts_with("## [Unreleased]"), "{fallback}");
    let near = "# Changelog\n\n## [0.2.01] - 2026-11-29\n\n- A thing (FEAT-001).\n";
    assert!(changelog_section_of(near, "0.2.0").is_none());
}

/// DOC-003 R-2: the changelog section of the listed release names each of its items a user or
/// operator can see (DEF-024: the list names its release).
#[test]
fn changelog_names_each_released_item() {
    let log = read("CHANGELOG.md");
    // The fixture: the release the list is for, and the items a user or operator can see in it.
    let list: serde_json::Value = serde_json::from_str(&read(
        "crates/sigillr-archtest/tests/fixtures/release-items.json",
    ))
    .expect("release-items.json is JSON");
    let version = list["version"]
        .as_str()
        .filter(|v| !v.is_empty())
        .expect("release-items.json names its release in `version`");
    let items: Vec<&str> = list["items"]
        .as_array()
        .expect("release-items.json lists item codes in `items`")
        .iter()
        .map(|c| c.as_str().expect("an item code is a string"))
        .collect();
    assert!(!items.is_empty(), "the fixture lists items");
    let section = changelog_section_of(&log, version)
        .unwrap_or_else(|| newest_changelog_section_with_entries(&log));
    for code in items {
        assert!(
            section.contains(&format!("({code})")) || section.contains(&format!("{code})")),
            "the changelog section of {version} names {code}"
        );
    }
}

/// DOC-003 R-3: the guide has a page on registering, logging in, adding a key and renewing a key.
#[test]
fn guide_has_registering_page() {
    let page = read("docs/guide/registering.md");
    let summary = read("docs/guide/SUMMARY.md");
    assert!(
        summary.contains("(registering.md)"),
        "SUMMARY.md links registering.md"
    );
    let headings: Vec<String> = page
        .lines()
        .filter_map(|l| l.strip_prefix("## "))
        .map(str::to_lowercase)
        .collect();
    for want in [
        "registering",
        "logging in",
        "adding a key",
        "renewing a key",
    ] {
        assert!(
            headings.iter().any(|h| h.contains(want)),
            "registering.md has a heading for `{want}`"
        );
    }
}

/// DEF-016 R-1: the guide's stylesheet widens the content column past mdBook's 750 px and lets
/// table cells wrap.
#[test]
fn guide_stylesheet_widens_content_and_wraps_tables() {
    let css = read("docs/guide/theme/brand.css");
    let line = css
        .lines()
        .find(|l| l.contains("--content-max-width"))
        .expect("brand.css sets --content-max-width");
    let px: Vec<u32> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    assert!(
        px.iter().any(|&n| n > 750),
        "--content-max-width is more than 750px: `{line}`"
    );
    let cells = css.lines().filter(|l| l.contains(".content table")).count();
    assert!(cells > 0, "brand.css has a rule for `.content table`");
    assert!(
        css.contains("overflow-wrap"),
        "brand.css wraps long table cells (overflow-wrap)"
    );
}

/// DEF-016 R-2: no guide page outside the release notes describes the project before its first
/// working release or cites an internal question number.
#[test]
fn guide_pages_describe_the_working_release() {
    let dir = repo_root().join("docs/guide");
    let mut pages: Vec<String> = std::fs::read_dir(&dir)
        .expect("docs/guide is readable")
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".md"))
        .collect();
    pages.sort();
    assert!(pages.len() > 10, "found the guide pages");
    for page in pages {
        let text = read(&format!("docs/guide/{page}"));
        let lower = text.to_lowercase();
        for phrase in ["only claims the name", "registry is on the roadmap"] {
            assert!(!lower.contains(phrase), "{page} says `{phrase}`");
        }
        let bytes = text.as_bytes();
        let cites_question = text.match_indices("Q-").any(|(i, _)| {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            before_ok && bytes.get(i + 2).is_some_and(u8::is_ascii_digit)
        });
        assert!(!cites_question, "{page} cites an internal question number");
    }
}

fn guide_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("guide folder is readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "releases") {
                continue;
            }
            guide_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "md") {
            out.push(path);
        }
    }
}

/// DEF-011 R-1: the guide's site URL is the root of the host that serves it, and no page links to
/// the old `/sigillr/` path.
#[test]
fn guide_site_url_is_the_host_root() {
    let book: toml::Value =
        toml::from_str(&read("docs/guide/book.toml")).expect("book.toml parses");
    let site_url = book["output"]["html"]["site-url"]
        .as_str()
        .expect("output.html.site-url is a string");
    assert_eq!(site_url, "/", "site-url is the root of the host");

    let mut files = Vec::new();
    guide_files(&repo_root().join("docs/guide"), &mut files);
    assert!(!files.is_empty(), "the guide has pages");
    for file in files {
        let text = std::fs::read_to_string(&file).expect("page is readable");
        let mut in_code = false;
        for (n, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                in_code = !in_code;
            }
            if in_code {
                continue;
            }
            // Link targets are written `](target)`; code spans sit between backticks.
            let mut rest = line;
            while let Some(i) = rest.find("](") {
                let after = &rest[i + 2..];
                let end = after.find(')').unwrap_or(after.len());
                let target = &after[..end];
                assert!(
                    !target.contains("/sigillr/") || target.contains("startr-trade/sigillr"),
                    "{}:{} links to the old /sigillr/ path: {target}",
                    file.display(),
                    n + 1
                );
                rest = &after[end..];
            }
        }
    }
}

/// FTR-016 R-5. The guide says, under "The secrets to create", who makes each of the five secrets
/// the service reads from Secret `sigillr` (you, or the module and with which switch), has a
/// subsection "Encrypt the state" with `enforced = true`, and carries the rotation rows (the
/// sealing key cannot be rotated); the example README no longer says the state holds no secret
/// values without a condition.
#[test]
fn guide_and_readme_describe_generated_secrets() {
    let guide = read("docs/guide/running.md");
    let start = guide
        .find("### The secrets to create")
        .expect("running.md lacks `The secrets to create`");
    let section = &guide[start..];
    let section = &section[..section[4..]
        .find("\n### Protecting")
        .map_or(section.len(), |e| e + 4)];
    assert!(
        section.contains("| Made by |"),
        "the secrets table has no `Made by` column"
    );
    for (key, switch) in [
        ("SIGILLR_INDEX_DATABASE_URL", "you, always"),
        ("SIGILLR_PRIVATE_DATABASE_URL", "you, always"),
        ("SIGILLR_CSRF_KEY", "`generate_secrets`"),
        ("SIGILLR_SEAL_KEY", "`generate_seal_key`"),
        ("registry-signing-key", "`generate_registry_signing_key`"),
    ] {
        let row = section
            .lines()
            .find(|l| l.starts_with("| `sigillr` | `") && l.contains(&format!("`{key}`")))
            .unwrap_or_else(|| panic!("the secrets table has no row for {key}"));
        assert!(
            row.contains(switch),
            "the row for {key} does not say `{switch}`: {row}"
        );
    }
    let rest = &guide[start..];
    let enc = rest
        .find("Encrypt the state")
        .expect("running.md has no `Encrypt the state` subsection");
    assert!(
        rest[enc..].contains("enforced = true"),
        "`Encrypt the state` lacks `enforced = true`"
    );
    for needle in [
        "-replace='module.sigillr.random_bytes.csrf_key[0]'",
        "-replace='module.sigillr.tls_private_key.registry_signing[0]'",
        "Cannot be rotated in this release",
        "kubernetes_manifest.generated_secret",
        "sigillr-generated",
    ] {
        assert!(rest.contains(needle), "running.md lacks `{needle}`");
    }
    let readme = read("deploy/tofu/envs/example/README.md");
    assert!(
        !readme.contains("state holds no secret values"),
        "the example README still says the state holds no secret values"
    );
    assert!(
        readme.contains("unless a generation switch is on"),
        "the example README does not condition what the state holds"
    );
}

//! README and guide say what works today (DOC-001): the version the README names, the comparison and
//! threat-model pages, the roadmap table and the community templates. No network.

use std::process::Command;

use sigillr_archtest::{read, read_path, repo_root, workspace_manifest};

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
        "crates/sigillr-archtest/tests/all/fixtures/milestones.json",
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
    let manifest = read_path(&workspace_manifest());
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

    // From 0.2.0 the README names the public instance with the sentence of the snippet's state
    // (DOC-007): `pending` needs the pending sentence, `live` the live one, and only the live
    // sentence is held to claiming no uptime.
    if v >= (0, 2, 0) {
        let (state, sentence) = public_instance();
        let line = status
            .lines()
            .find(|l| *l == sentence)
            .expect("Status holds the snippet's sentence as a line");
        match state.as_str() {
            "pending" => assert_eq!(line, pending_sentence(), "the pending sentence"),
            "live" => {
                assert_eq!(line, live_sentence(), "the live sentence");
                for word in ["live", "available", "up", "online"] {
                    assert!(
                        !has_word(line, word),
                        "public instance line claims `{word}`"
                    );
                }
            }
            other => panic!("the snippet's state is `{other}`"),
        }
    }
}

/// The public instance's sentence while it is being deployed (DOC-007).
fn pending_sentence() -> String {
    let (host, op) = sigillr_archtest::public_instance();
    format!(
        "The public instance, {host}, is run by {op} and is being deployed; the addresses in this guide's examples answer once it runs."
    )
}

/// The public instance's sentence once it runs.
fn live_sentence() -> String {
    let (host, op) = sigillr_archtest::public_instance();
    format!("The public instance is run by {op} at {host}.")
}

/// The snippet `docs/guide/snippets/public-instance.txt`: its state (line 1, `state: <state>`)
/// and its sentence (line 2).
fn public_instance() -> (String, String) {
    let text = read("docs/guide/snippets/public-instance.txt");
    let mut lines = text.lines();
    let state = lines
        .next()
        .and_then(|l| l.strip_prefix("state: "))
        .expect("line 1 of the snippet is `state: <state>`")
        .to_owned();
    let sentence = lines.next().expect("line 2 is the sentence").to_owned();
    (state, sentence)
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
    let out = sigillr_testkit::tool::run_tool(
        Command::new("kanbanr")
            .args(["milestone", "list", "--json"])
            .current_dir(&root),
        sigillr_testkit::tool::TOOL_TIMEOUT,
    )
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
    let releases = milestone_releases(&read(
        "crates/sigillr-archtest/tests/all/fixtures/milestones.json",
    ));
    let expected: Vec<String> = milestones_fixture()
        .into_iter()
        .map(|(code, name, deps)| {
            let deps = if deps.is_empty() {
                "none".to_string()
            } else {
                deps.join(", ")
            };
            let cell = releases_cell(releases.get(&code).map_or(&[][..], Vec::as_slice));
            format!("| {code} | {name} | {deps} | {cell} |")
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
    let (_, sentence) = public_instance();
    assert!(
        readme.lines().any(|l| l == sentence),
        "README has line 2 of the public-instance snippet: {sentence}"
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
        "crates/sigillr-archtest/tests/all/fixtures/release-items.json",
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
        "Cannot be rotated.",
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

/// The `releases` field of each milestone in the fixture (`v<version> released` or
/// `v<version> planned`; an empty list is shown as `later`), by code (DOC-007).
fn milestone_releases(text: &str) -> std::collections::BTreeMap<String, Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(text).expect("milestones are JSON");
    value
        .as_array()
        .expect("milestones are a JSON array")
        .iter()
        .map(|m| {
            let code = m["code"].as_str().expect("milestone has `code`").to_owned();
            let releases = m["releases"]
                .as_array()
                .unwrap_or_else(|| panic!("{code} has a `releases` list"))
                .iter()
                .map(|r| r.as_str().expect("a release is a string").to_owned())
                .collect();
            (code, releases)
        })
        .collect()
}

/// The roadmap table's Releases cell for a milestone's `releases` list.
fn releases_cell(releases: &[String]) -> String {
    if releases.is_empty() {
        "later".to_owned()
    } else {
        releases.join(", ")
    }
}

/// Every version with a notes page `docs/guide/releases/v<version>.md`.
fn notes_versions() -> std::collections::BTreeSet<Version> {
    std::fs::read_dir(repo_root().join("docs/guide/releases"))
        .expect("the release notes folder")
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            parse_version(name.strip_prefix('v')?.strip_suffix(".md")?)
        })
        .collect()
}

/// What is wrong with the fixture's `releases` fields: MS-008 is listed; each entry is
/// `v<version> released` or `v<version> planned`, in version order, released exactly when its
/// notes page exists.
fn milestone_release_problems(
    fixture: &str,
    notes: &std::collections::BTreeSet<Version>,
) -> Vec<String> {
    let mut out = Vec::new();
    let value: serde_json::Value = match serde_json::from_str(fixture) {
        Ok(v) => v,
        Err(e) => return vec![format!("not JSON: {e}")],
    };
    let Some(list) = value.as_array() else {
        return vec!["not a JSON array".to_owned()];
    };
    if !list.iter().any(|m| m["code"] == "MS-008") {
        out.push("MS-008 is not listed".to_owned());
    }
    for m in list {
        let code = m["code"].as_str().unwrap_or("?");
        let Some(releases) = m["releases"].as_array() else {
            out.push(format!("{code} has no `releases` list"));
            continue;
        };
        let mut last: Option<Version> = None;
        for r in releases {
            let r = r.as_str().unwrap_or_default();
            let parsed = r
                .split_once(' ')
                .and_then(|(v, state)| Some((parse_version(v.strip_prefix('v')?)?, state)));
            let Some((v, state)) = parsed else {
                out.push(format!(
                    "{code}: `{r}` is not `v<version> released|planned`"
                ));
                continue;
            };
            let want = if notes.contains(&v) {
                "released"
            } else {
                "planned"
            };
            if state != want {
                out.push(format!("{code}: `{r}` should say {want}"));
            }
            if last.is_some_and(|l| l >= v) {
                out.push(format!("{code}: `{r}` is out of version order"));
            }
            last = Some(v);
        }
    }
    out
}

/// Each milestone's releases from the board: the `release` fields of its items.
fn board_milestone_releases()
-> Option<std::collections::BTreeMap<String, std::collections::BTreeSet<Version>>> {
    let root = repo_root();
    let board_present = std::env::var_os("KANBANR_DATA_DIR").is_some()
        || root
            .parent()
            .is_some_and(|p| p.join("sigillr.kanbanr").is_dir());
    if !board_present {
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
    let items: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let mut map: std::collections::BTreeMap<String, std::collections::BTreeSet<Version>> =
        std::collections::BTreeMap::new();
    for f in items.as_array()? {
        let (Some(ms), Some(rel)) = (f["milestone"].as_str(), f["release"].as_str()) else {
            continue;
        };
        if let Some(v) = rel.strip_prefix('v').and_then(parse_version) {
            map.entry(ms.to_owned()).or_default().insert(v);
        }
    }
    Some(map)
}

/// DOC-007 R-4: the milestones fixture lists MS-008 and, per milestone, each release that holds
/// its items, marked released or planned by its notes page; where the board is present, the
/// releases are those of the items' release fields.
#[test]
fn roadmap_table_says_releases_per_milestone() {
    let notes: std::collections::BTreeSet<Version> = [(0, 2, 0)].into();
    let fault = r#"[{"code": "MS-002", "name": "x", "depends_on": [], "releases": ["v0.2.0 released", "v0.2.1 released"]}]"#;
    let found = milestone_release_problems(fault, &notes);
    assert!(
        found.iter().any(|p| p.contains("v0.2.1 released")),
        "a planned release marked released passes: {found:?}"
    );
    assert!(
        found.iter().any(|p| p.contains("MS-008")),
        "a fixture without MS-008 passes: {found:?}"
    );

    let fixture = read("crates/sigillr-archtest/tests/all/fixtures/milestones.json");
    let found = milestone_release_problems(&fixture, &notes_versions());
    assert!(found.is_empty(), "milestones.json: {found:#?}");

    match board_milestone_releases() {
        Some(board) => {
            for (code, releases) in milestone_releases(&fixture) {
                let listed: std::collections::BTreeSet<Version> = releases
                    .iter()
                    .filter_map(|r| parse_version(r.split(' ').next()?.strip_prefix('v')?))
                    .collect();
                let want = board.get(&code).cloned().unwrap_or_default();
                assert_eq!(
                    listed, want,
                    "{code}: the releases of its items on the board"
                );
            }
        }
        None => println!("board not available, the board half skipped"),
    }
}

/// What is wrong once the notes page of the workspace's version exists: the README's and the
/// landing page's version lines, the roadmap's first Released entry and the `State:` line of that
/// version's section (if the roadmap has one) all name it, and no entry of the milestones fixture
/// still says `v<version> planned`.
fn release_files_problems(
    workspace: Version,
    notes_exist: bool,
    readme: &str,
    landing: &str,
    roadmap: &str,
    milestones: &str,
) -> Vec<String> {
    if !notes_exist {
        return Vec::new();
    }
    let w = show(workspace);
    let mut out = Vec::new();
    let line = format!("Released version: {w}");
    if !readme.lines().any(|l| l == line) {
        out.push(format!("the README lacks `{line}`"));
    }
    if !landing.lines().any(|l| l == line) {
        out.push(format!("the landing page lacks `{line}`"));
    }
    let planned = format!("\"v{w} planned\"");
    if milestones.contains(&planned) {
        out.push(format!("the milestones fixture still says {planned}"));
    }
    let released = roadmap
        .split_once("\n## Released")
        .map(|(_, rest)| rest.split("\n## ").next().unwrap_or_default());
    let first = released.and_then(|r| r.lines().find(|l| l.starts_with("- ")));
    if !first.is_some_and(|l| l.contains(&format!("](releases/v{w}.md)"))) {
        out.push(format!(
            "the roadmap's first Released entry is not v{w}: {first:?}"
        ));
    }
    let head = format!("\n### v{w}\n");
    if let Some((_, rest)) = roadmap.split_once(&head) {
        let body = rest.split("\n#").next().unwrap_or_default();
        if !body.lines().any(|l| l.trim() == "State: released") {
            out.push(format!("the roadmap's `### v{w}` lacks `State: released`"));
        }
    }
    out
}

/// DOC-007 R-3, DOC-008 R-3: once the notes page of the workspace's version exists, the README's
/// and the landing page's version lines, the roadmap's newest Released entry, the milestone
/// fixture's states and the workspace version agree.
#[test]
fn release_files_agree_once_notes_exist() {
    let roadmap_fault = "# Roadmap\n\n## Released\n\n- [v0.2.1](releases/v0.2.1.md)\n\n### v0.2.1\n\nState: released\n";
    let readme_fault = "## Status\n\nReleased version: 0.2.0\n";
    let landing_ok = "Released version: 0.2.1\n";
    let found = release_files_problems(
        (0, 2, 1),
        true,
        readme_fault,
        landing_ok,
        roadmap_fault,
        "[]",
    );
    assert_eq!(
        found.len(),
        1,
        "a README at the older version passes: {found:?}"
    );
    let found = release_files_problems(
        (0, 2, 1),
        true,
        "Released version: 0.2.1\n",
        "Released version: 0.2.0\n",
        roadmap_fault,
        "[]",
    );
    assert_eq!(
        found.len(),
        1,
        "a landing page at the older version passes: {found:?}"
    );
    let found = release_files_problems(
        (0, 2, 1),
        true,
        "Released version: 0.2.1\n",
        landing_ok,
        roadmap_fault,
        r#"[{"releases": ["v0.2.1 planned"]}]"#,
    );
    assert_eq!(
        found.len(),
        1,
        "a fixture still saying planned passes: {found:?}"
    );
    assert!(release_files_problems((0, 2, 1), false, readme_fault, "", "", "").is_empty());

    let manifest = read_path(&workspace_manifest());
    let workspace = manifest
        .lines()
        .find_map(|l| l.strip_prefix("version = \"")?.strip_suffix('"'))
        .and_then(parse_version)
        .expect("workspace version");
    let found = release_files_problems(
        workspace,
        notes_versions().contains(&workspace),
        &read("README.md"),
        &read("docs/guide/introduction.md"),
        &read("docs/guide/roadmap.md"),
        &read("crates/sigillr-archtest/tests/all/fixtures/milestones.json"),
    );
    assert!(found.is_empty(), "{found:#?}");
}

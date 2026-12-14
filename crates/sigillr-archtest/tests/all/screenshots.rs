//! The screenshot tool and its images (FTR-021): the tool stays outside the product workspace with
//! its grid image pinned (R-2), the browser policy names only the local login hosts (R-3).

use sigillr_archtest::{read, read_path, repo_root, workspace_manifest};

#[test]
fn screenshots_tool_is_outside_the_workspace_and_pinned() {
    // Not a member of the product workspace, and its own workspace.
    let root = read_path(&workspace_manifest());
    assert!(
        root.contains("members = [\"crates/*\"]"),
        "the root workspace lists crates/* only"
    );
    assert!(
        !root.contains("tools/"),
        "the root manifest must not mention tools/"
    );
    let tool = read("tools/screenshots/Cargo.toml");
    assert!(
        tool.lines().any(|l| l.trim() == "[workspace]"),
        "tools/screenshots/Cargo.toml needs its own [workspace] table"
    );
    assert!(
        tool.lines().any(|l| l.trim() == "publish = false"),
        "the tool is never published"
    );
    assert!(
        !repo_root().join("crates/screenshots").exists(),
        "the tool must not live under crates/"
    );

    // Every image in the compose file is pinned by digest and never `latest`.
    let compose = read("tools/screenshots/docker-compose.yml");
    let mut images = 0;
    for line in compose.lines().map(str::trim) {
        let Some(image) = line.strip_prefix("image:") else {
            continue;
        };
        images += 1;
        let image = image.trim();
        let digest = image
            .split_once("@sha256:")
            .unwrap_or_else(|| panic!("image {image} is not pinned by digest"))
            .1;
        assert!(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            "image {image}: the digest is not 64 hex digits"
        );
        assert!(!image.contains("latest"), "image {image} names latest");
    }
    assert!(images >= 1, "the compose file names no image");

    // The script starts no image of its own: the grid image comes from the compose file.
    let script = read("tools/screenshots/capture.sh");
    // (a command continued over lines with a trailing backslash counts as one line)
    for line in script
        .replace("\\\n", " ")
        .lines()
        .filter(|l| l.contains("docker run"))
    {
        assert!(
            line.contains("$GRID_IMAGE") || line.trim_start().starts_with('#'),
            "capture.sh runs an image that is not read from the compose file: {line}"
        );
    }
}

#[test]
fn grid_policy_selects_only_the_local_login_hosts() {
    let text = read("tools/screenshots/grid/policy.json");
    let policy: serde_json::Value = serde_json::from_str(&text).expect("policy.json parses");
    let object = policy.as_object().expect("policy.json is an object");
    assert_eq!(object.len(), 1, "exactly one policy key: {object:?}");
    let rules = object
        .get("AutoSelectCertificateForUrls")
        .and_then(|v| v.as_array())
        .expect("AutoSelectCertificateForUrls is a list");
    assert_eq!(rules.len(), 1, "exactly one entry");
    let rule: serde_json::Value =
        serde_json::from_str(rules[0].as_str().expect("the entry is a JSON string"))
            .expect("the entry parses");
    assert_eq!(rule["pattern"], "https://[*.]sigillr.localhost");
    let filter = rule["filter"].as_object().expect("filter is an object");
    assert!(filter.is_empty(), "the filter is empty: {filter:?}");
}

// ---- The manifest checks (FTR-021 R-8, R-9) ----

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

const SCREENS_DIR: &str = "docs/guide/images/screens/";
const MANIFEST: &str = "docs/guide/images/screens/manifest.json";
/// The recording's poster is a still of a terminal, checked by the register page's own tests.
const EXEMPT: &[&str] = &["docs/guide/media/quickstart-poster.png"];

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Targets of `](target)` links and of `src="..."` attributes.
fn link_targets(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("](") {
        rest = &rest[i + 2..];
        if let Some(j) = rest.find(')') {
            out.push(rest[..j].trim().to_string());
        }
    }
    let mut rest = text;
    while let Some(i) = rest.find("src=\"") {
        rest = &rest[i + 5..];
        if let Some(j) = rest.find('"') {
            out.push(rest[..j].trim().to_string());
        }
    }
    out
}

fn is_raster(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp"]
        .iter()
        .any(|e| p.ends_with(e))
}

/// `target` as written in the page `source`, as a repository-relative path.
fn resolve(source: &str, target: &str) -> String {
    let target = target.split(['#', '?']).next().unwrap_or("");
    let mut parts: Vec<&str> = Path::new(source).parent().map_or(vec![], |p| {
        p.to_str()
            .unwrap_or("")
            .split('/')
            .filter(|s| !s.is_empty())
            .collect()
    });
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// The raster images the pages point at: (page, resolved path).
fn raster_targets(pages: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (source, text) in pages {
        for t in link_targets(text) {
            if t.contains("://") || t.starts_with("mailto:") {
                continue;
            }
            let path = resolve(source, &t);
            if is_raster(&path) && !EXEMPT.contains(&path.as_str()) {
                out.push((source.clone(), path));
            }
        }
    }
    out
}

fn parse(manifest: &str) -> Result<Vec<serde_json::Value>, String> {
    let v: serde_json::Value =
        serde_json::from_str(manifest).map_err(|e| format!("manifest.json: {e}"))?;
    v["images"]
        .as_array()
        .cloned()
        .ok_or_else(|| "manifest.json has no images list".to_string())
}

fn entry<'a>(images: &'a [serde_json::Value], path: &str) -> Option<&'a serde_json::Value> {
    images.iter().find(|e| {
        e["file"]
            .as_str()
            .is_some_and(|f| format!("{SCREENS_DIR}{f}") == path)
    })
}

/// Every raster image a page points at is a file under the screens folder, listed in the manifest,
/// with the listed hash and size. `files` maps repository-relative paths to their bytes.
fn page_image_problems(
    manifest: Option<&str>,
    files: &BTreeMap<String, Vec<u8>>,
    pages: &[(String, String)],
) -> Vec<String> {
    let images = match manifest.map(parse) {
        Some(Ok(i)) => i,
        Some(Err(e)) => return vec![e],
        None => vec![],
    };
    let mut problems = Vec::new();
    for (source, path) in raster_targets(pages) {
        if !path.starts_with(SCREENS_DIR) {
            problems.push(format!(
                "{source}: {path} is not under {SCREENS_DIR} (a hand-made image)"
            ));
            continue;
        }
        let Some(bytes) = files.get(&path) else {
            problems.push(format!("{source}: {path} does not exist"));
            continue;
        };
        let Some(e) = entry(&images, &path) else {
            problems.push(format!(
                "{source}: {path} is not in the manifest (a hand-made image)"
            ));
            continue;
        };
        if e["sha256"].as_str() != Some(hex(bytes).as_str())
            || e["bytes"].as_u64() != Some(bytes.len() as u64)
        {
            problems.push(format!(
                "{source}: {path} differs from the manifest (changed after it was made)"
            ));
        }
    }
    problems
}

/// Every manifest entry has its file with the listed hash and size, a width of 1280 or 390 and at
/// most 200 KB.
fn manifest_entry_problems(manifest: &str, files: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
    let images = match parse(manifest) {
        Ok(i) => i,
        Err(e) => return vec![e],
    };
    let mut problems = Vec::new();
    for e in &images {
        let file = e["file"].as_str().unwrap_or("?");
        let path = format!("{SCREENS_DIR}{file}");
        match files.get(&path) {
            None => problems.push(format!("{path} is listed but does not exist")),
            Some(b) => {
                if e["sha256"].as_str() != Some(hex(b).as_str())
                    || e["bytes"].as_u64() != Some(b.len() as u64)
                {
                    problems.push(format!("{path} differs from the manifest"));
                }
                if b.len() > 204_800 {
                    problems.push(format!("{path} is over 200 KB"));
                }
            }
        }
        if !matches!(e["width"].as_u64(), Some(1280 | 390)) {
            problems.push(format!("{path}: width is not 1280 or 390"));
        }
    }
    problems
}

/// Two manifest entries with the same hash are the same picture under two names: a screen that shows
/// nothing of its own (as the permanence notice did before it was cropped to its block).
fn duplicate_hash_problems(manifest: &str) -> Vec<String> {
    let images = match parse(manifest) {
        Ok(i) => i,
        Err(e) => return vec![e],
    };
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    let mut problems = Vec::new();
    for e in &images {
        let (Some(file), Some(hash)) = (e["file"].as_str(), e["sha256"].as_str()) else {
            continue;
        };
        if let Some(first) = seen.insert(hash, file) {
            problems.push(format!("{file} has the same hash as {first}"));
        }
    }
    problems
}

/// The README holds at least one manifest image.
fn readme_problem(manifest: Option<&str>, readme: &str) -> Option<String> {
    let images = manifest.and_then(|m| parse(m).ok()).unwrap_or_default();
    let shown = raster_targets(&[("README.md".to_string(), readme.to_string())])
        .into_iter()
        .any(|(_, p)| entry(&images, &p).is_some());
    (!shown).then(|| "README.md shows no screenshot from the manifest".to_string())
}

// ---- The real tree ----

fn real_pages() -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).expect("read dir") {
            let p = e.expect("entry").path();
            if p.is_dir() {
                walk(&p, out);
            } else if p.extension().is_some_and(|x| x == "md") {
                out.push(p);
            }
        }
    }
    let root = repo_root();
    let mut paths = vec![root.join("README.md")];
    walk(&root.join("docs/guide"), &mut paths);
    paths
        .into_iter()
        .map(|p| {
            let rel = p
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&p).expect("read page");
            (rel, text)
        })
        .collect()
}

fn real_files() -> BTreeMap<String, Vec<u8>> {
    let dir = repo_root().join(SCREENS_DIR);
    let mut out = BTreeMap::new();
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if e.path().is_file() {
                let name = e.file_name().to_string_lossy().to_string();
                out.insert(
                    format!("{SCREENS_DIR}{name}"),
                    std::fs::read(e.path()).expect("read image"),
                );
            }
        }
    }
    out
}

fn real_manifest() -> Option<String> {
    std::fs::read_to_string(repo_root().join(MANIFEST)).ok()
}

fn points_at_screens(pages: &[(String, String)]) -> bool {
    raster_targets(pages)
        .iter()
        .any(|(_, p)| p.starts_with(SCREENS_DIR))
}

#[test]
fn guide_and_readme_images_are_in_the_manifest() {
    // Fixtures: a manifest with one image, a page for each failure.
    let fixture = read("crates/sigillr-archtest/tests/all/fixtures/screenshots-manifest.json");
    let mut files = BTreeMap::new();
    files.insert(
        format!("{SCREENS_DIR}account-1280.png"),
        b"hello world".to_vec(),
    );
    let page = |text: &str| vec![("docs/guide/a.md".to_string(), text.to_string())];
    let ok = page("![x](images/screens/account-1280.png) and ![logo](images/brand/lockup.svg)");
    assert!(page_image_problems(Some(&fixture), &files, &ok).is_empty());
    let hand_made = page("![x](images/screens/made-by-hand.png)");
    assert_eq!(
        page_image_problems(Some(&fixture), &files, &hand_made).len(),
        1
    );
    let elsewhere = page("![x](images/other.png)");
    assert_eq!(
        page_image_problems(Some(&fixture), &files, &elsewhere).len(),
        1
    );
    let missing = page("![x](images/screens/account-1280.png)");
    assert_eq!(
        page_image_problems(Some(&fixture), &BTreeMap::new(), &missing).len(),
        1
    );
    let mut changed = files.clone();
    changed.insert(
        format!("{SCREENS_DIR}account-1280.png"),
        b"hello there".to_vec(),
    );
    assert_eq!(page_image_problems(Some(&fixture), &changed, &ok).len(), 1);

    // The real tree. Before the first run there is no manifest and no page points at a screen.
    let pages = real_pages();
    let manifest = real_manifest();
    if manifest.is_none() {
        assert!(
            !points_at_screens(&pages),
            "a page points at a screenshot but there is no manifest.json"
        );
    }
    let problems = page_image_problems(manifest.as_deref(), &real_files(), &pages);
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn manifest_entries_have_files_with_the_listed_hash() {
    let fixture = read("crates/sigillr-archtest/tests/all/fixtures/screenshots-manifest.json");
    let mut files = BTreeMap::new();
    files.insert(
        format!("{SCREENS_DIR}account-1280.png"),
        b"hello world".to_vec(),
    );
    assert!(manifest_entry_problems(&fixture, &files).is_empty());
    assert_eq!(manifest_entry_problems(&fixture, &BTreeMap::new()).len(), 1);
    files.insert(
        format!("{SCREENS_DIR}account-1280.png"),
        b"hello there".to_vec(),
    );
    assert_eq!(manifest_entry_problems(&fixture, &files).len(), 1);
    let wide = fixture.replace("\"width\": 1280", "\"width\": 1000");
    files.insert(
        format!("{SCREENS_DIR}account-1280.png"),
        b"hello world".to_vec(),
    );
    assert_eq!(manifest_entry_problems(&wide, &files).len(), 1);

    if let Some(m) = real_manifest() {
        let problems = manifest_entry_problems(&m, &real_files());
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

#[test]
fn manifest_images_have_distinct_hashes() {
    let fixture = read("crates/sigillr-archtest/tests/all/fixtures/screenshots-manifest.json");
    assert!(duplicate_hash_problems(&fixture).is_empty());
    let mut v: serde_json::Value = serde_json::from_str(&fixture).unwrap();
    let mut twin = v["images"][0].clone();
    twin["file"] = "sign-up-1280.png".into();
    v["images"].as_array_mut().unwrap().push(twin);
    let problems = duplicate_hash_problems(&v.to_string());
    assert_eq!(
        problems,
        ["sign-up-1280.png has the same hash as account-1280.png"]
    );

    if let Some(m) = real_manifest() {
        let problems = duplicate_hash_problems(&m);
        assert!(problems.is_empty(), "{problems:#?}");
    }
}

#[test]
fn readme_shows_a_screenshot_from_the_manifest() {
    let fixture = read("crates/sigillr-archtest/tests/all/fixtures/screenshots-manifest.json");
    let with = "![x](docs/guide/images/screens/account-1280.png)";
    assert!(readme_problem(Some(&fixture), with).is_none());
    assert!(
        readme_problem(
            Some(&fixture),
            "![x](docs/guide/images/screens/other-1280.png)"
        )
        .is_some()
    );
    assert!(readme_problem(Some(&fixture), "no image").is_some());

    let manifest = real_manifest();
    if manifest.is_none() && !points_at_screens(&real_pages()) {
        return; // before the first run: nothing to show yet
    }
    let problem = readme_problem(manifest.as_deref(), &read("README.md"));
    assert!(problem.is_none(), "{problem:?}");
}

/// Runs `bash <script> <arg>` in the tool folder with one extra environment variable; the exit
/// code and the standard output lines.
#[cfg(unix)]
fn run_print(script: &str, arg: &str, env: Option<(&str, &str)>) -> (i32, Vec<String>) {
    let mut cmd = std::process::Command::new("bash");
    cmd.arg(sigillr_archtest::repo_root().join(script))
        .arg(arg)
        .current_dir(sigillr_archtest::repo_root());
    if let Some((k, v)) = env {
        cmd.env(k, v);
    }
    let out = sigillr_testkit::tool::run_tool(&mut cmd, sigillr_testkit::tool::TOOL_TIMEOUT)
        .expect("the script runs");
    (
        out.status.code().expect("an exit code"),
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect(),
    )
}

/// The `image:` values of a compose file, trimmed, without those starting `${`.
#[cfg(unix)]
fn compose_images(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim_start().strip_prefix("image:"))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.starts_with("${"))
        .collect()
}

/// DEF-068 R-2. The capture script reads the grid image of its compose file as written, with or
/// without a registry host.
#[cfg(unix)]
#[test]
fn screenshot_capture_reads_the_compose_image() {
    assert!(
        read("tools/screenshots/capture.sh").contains("--print-image)"),
        "the script has no --print-image mode"
    );
    let (code, lines) = run_print("tools/screenshots/capture.sh", "--print-image", None);
    assert_eq!(code, 0, "the real compose file");
    assert_eq!(
        lines,
        compose_images(&read("tools/screenshots/docker-compose.yml")),
        "the printed image is the compose file's"
    );

    let dir = std::env::temp_dir().join(format!("sigillr-shots-image-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("fixture dir");
    let image = format!(
        "docker.io/selenium/standalone-chromium@sha256:{}",
        "c".repeat(64)
    );
    let qualified = dir.join("qualified.yml");
    std::fs::write(&qualified, format!("    image: {image}\n")).expect("fixture");
    let env = ("SHOTS_COMPOSE", qualified.to_str().expect("utf-8"));
    let (code, lines) = run_print("tools/screenshots/capture.sh", "--print-image", Some(env));
    assert_eq!(code, 0, "a qualified reference");
    assert_eq!(lines, vec![image], "as written");

    let unpinned = dir.join("unpinned.yml");
    std::fs::write(
        &unpinned,
        "    image: selenium/standalone-chromium:latest\n",
    )
    .expect("fixture");
    let env = ("SHOTS_COMPOSE", unpinned.to_str().expect("utf-8"));
    let (code, _) = run_print("tools/screenshots/capture.sh", "--print-image", Some(env));
    assert_eq!(code, 1, "an unpinned image");
    let _ = std::fs::remove_dir_all(&dir);
}

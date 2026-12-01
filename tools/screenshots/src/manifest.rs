//! `manifest.json`: which image was made from which page, and a fingerprint of the page sources.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub file: String,
    pub page: String,
    pub route: String,
    pub persona: String,
    /// `light` or `dark`: the colour theme the image was captured in (`light` in a manifest
    /// written before themes).
    #[serde(default = "light")]
    pub theme: String,
    pub width: u32,
    pub height: u32,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub tool: String,
    pub version: u32,
    pub instance: String,
    pub pages_sha256: String,
    pub images: Vec<Entry>,
}

pub const FILE: &str = "manifest.json";

fn light() -> String {
    "light".into()
}

impl Manifest {
    pub fn new(pages_sha256: String, images: Vec<Entry>) -> Self {
        Manifest {
            tool: "sigillr-screenshots".into(),
            version: 1,
            instance: "quickstart".into(),
            pages_sha256,
            images,
        }
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Pretty JSON in struct order, images sorted by file, a trailing newline and no timestamp.
pub fn write(dir: &Path, m: &Manifest) -> Result<()> {
    let mut m = m.clone();
    m.images.sort_by(|a, b| a.file.cmp(&b.file));
    let mut text = serde_json::to_string_pretty(&m)?;
    text.push('\n');
    fs::write(dir.join(FILE), text).with_context(|| format!("writing {}", dir.join(FILE).display()))
}

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            files_under(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// SHA-256 over `<relative path>\n<bytes>\n` of every template, `app.css` and `passkey.js`, in
/// sorted relative-path order: the files that decide how a page looks.
pub fn pages_hash(repo: &Path) -> Result<String> {
    let mut files = Vec::new();
    files_under(&repo.join("crates/sigillr-web/templates"), &mut files)?;
    files.push(repo.join("crates/sigillr-web/assets/app.css"));
    files.push(repo.join("crates/sigillr-web/assets/passkey.js"));
    let mut named: Vec<(String, PathBuf)> = files
        .into_iter()
        .map(|p| {
            (
                p.strip_prefix(repo)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/"),
                p,
            )
        })
        .collect();
    named.sort();
    let mut h = Sha256::new();
    for (rel, path) in named {
        h.update(rel.as_bytes());
        h.update(b"\n");
        h.update(fs::read(&path).with_context(|| format!("reading {}", path.display()))?);
        h.update(b"\n");
    }
    Ok(hex(&h.finalize()))
}

/// Problems with the committed images, empty when they are current.
pub fn check(repo: &Path, dir: &Path) -> Result<Vec<String>> {
    let path = dir.join(FILE);
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(_) => {
            return Ok(vec![format!(
                "{} is missing: run make screenshots",
                path.display()
            )]);
        }
    };
    let m: Manifest =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    let mut problems = Vec::new();
    if m.pages_sha256 != pages_hash(repo)? {
        problems.push("the page templates or styles changed since the screenshots were made: run make screenshots".to_string());
    }
    for e in &m.images {
        match fs::read(dir.join(&e.file)) {
            Ok(b) if sha256_hex(&b) == e.sha256 => {}
            Ok(_) => problems.push(format!("{} differs from the manifest", e.file)),
            Err(_) => problems.push(format!("{} is listed but missing", e.file)),
        }
    }
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sigillr-shots-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn entry(file: &str) -> Entry {
        Entry {
            file: file.into(),
            page: "the account page".into(),
            route: "/me".into(),
            persona: "registered".into(),
            theme: "light".into(),
            width: 1280,
            height: 800,
            bytes: 10,
            sha256: sha256_hex(file.as_bytes()),
        }
    }

    #[test]
    fn manifest_lists_each_image_with_page_size_and_hash() {
        let dir = temp("write");
        write(
            &dir,
            &Manifest::new(
                "0".repeat(64),
                vec![entry("b-1280.png"), entry("a-1280.png")],
            ),
        )
        .unwrap();
        let text = fs::read_to_string(dir.join(FILE)).unwrap();
        assert!(text.ends_with("}\n"));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let images = v["images"].as_array().unwrap();
        assert_eq!(images[0]["file"], "a-1280.png", "sorted by file");
        for i in images {
            for key in [
                "file", "page", "route", "persona", "theme", "width", "height", "bytes",
            ] {
                assert!(!i[key].is_null(), "{key}");
            }
            assert_eq!(i["sha256"].as_str().unwrap().len(), 64);
        }
        let lower = text.to_lowercase();
        assert!(
            !lower.contains("time") && !lower.contains("date"),
            "no timestamp key"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn check_reports_stale_screenshots() {
        let repo = temp("check");
        let templates = repo.join("crates/sigillr-web/templates");
        let assets = repo.join("crates/sigillr-web/assets");
        fs::create_dir_all(&templates).unwrap();
        fs::create_dir_all(&assets).unwrap();
        fs::write(templates.join("me.html"), "one").unwrap();
        fs::write(assets.join("app.css"), "css").unwrap();
        fs::write(assets.join("passkey.js"), "js").unwrap();
        let dir = repo.join("docs/guide/images/screens");
        fs::create_dir_all(&dir).unwrap();
        write(&dir, &Manifest::new(pages_hash(&repo).unwrap(), vec![])).unwrap();
        assert!(check(&repo, &dir).unwrap().is_empty());
        fs::write(templates.join("me.html"), "two").unwrap();
        assert_eq!(check(&repo, &dir).unwrap().len(), 1);
        fs::remove_dir_all(&repo).unwrap();
    }
}

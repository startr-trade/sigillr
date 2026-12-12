//! sigillr-archtest: repository checks run as tests.

use std::path::{Path, PathBuf};

/// Whether `manifest` is a `Cargo.toml` holding a `[workspace]` table.
fn is_workspace_manifest(manifest: &Path) -> bool {
    std::fs::read_to_string(manifest).is_ok_and(|t| t.lines().any(|l| l.trim() == "[workspace]"))
}

/// The tool's own manifest folder when the tool sits inside a larger workspace (`.standalone/`
/// under the tool's folder), or `None` when the tool is its own repository.
fn standalone_dir() -> Option<PathBuf> {
    let dir = tool_root().join(".standalone");
    dir.join("Cargo.toml").is_file().then_some(dir)
}

/// The tool's folder: the nearest ancestor of this crate's manifest directory that holds
/// `crates/` and either `.standalone/Cargo.toml` (the tool inside a larger workspace) or a
/// `Cargo.toml` with `[workspace]` (the tool as its own repository).
pub fn tool_root() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.ancestors()
        .find(|p| {
            p.join("crates").is_dir()
                && (p.join(".standalone/Cargo.toml").is_file()
                    || is_workspace_manifest(&p.join("Cargo.toml")))
        })
        .unwrap_or_else(|| panic!("no ancestor of {} is the tool's folder", dir.display()))
        .to_path_buf()
}

/// The tool's folder; an alias of [`tool_root`].
pub fn repo_root() -> PathBuf {
    tool_root()
}

/// The tool's own workspace manifest: `.standalone/Cargo.toml` inside a larger workspace,
/// `Cargo.toml` at the tool's folder otherwise.
pub fn workspace_manifest() -> PathBuf {
    standalone_dir()
        .unwrap_or_else(tool_root)
        .join("Cargo.toml")
}

/// The tool's toolchain file: `.standalone/rust-toolchain.toml` inside a larger workspace,
/// `rust-toolchain.toml` at the tool's folder otherwise.
pub fn toolchain_file() -> PathBuf {
    standalone_dir()
        .unwrap_or_else(tool_root)
        .join("rust-toolchain.toml")
}

/// The lock file cargo uses: inside a larger workspace, the `Cargo.lock` beside the nearest
/// `Cargo.toml` with `[workspace]` above the tool's folder; `Cargo.lock` at the tool's folder
/// otherwise.
pub fn lock_file() -> PathBuf {
    cargo_root().join("Cargo.lock")
}

/// The folder cargo subcommands over the workspace run from: the larger workspace's root when
/// the tool sits inside one, the tool's folder otherwise.
pub fn cargo_root() -> PathBuf {
    let root = tool_root();
    if standalone_dir().is_none() {
        return root;
    }
    root.ancestors()
        .skip(1)
        .find(|p| is_workspace_manifest(&p.join("Cargo.toml")))
        .unwrap_or_else(|| panic!("no workspace manifest above {}", root.display()))
        .to_path_buf()
}

/// Whether `path` lies under the tool's folder (for cargo output that also lists other
/// tools' packages inside a larger workspace).
pub fn under_tool_root(path: &Path) -> bool {
    path.starts_with(tool_root())
}

/// The names of the packages under the tool's `crates/` folder.
pub fn tool_package_names() -> std::collections::BTreeSet<String> {
    let mut names = std::collections::BTreeSet::new();
    let crates = tool_root().join("crates");
    for entry in std::fs::read_dir(&crates)
        .unwrap_or_else(|e| panic!("cannot list {}: {e}", crates.display()))
    {
        let manifest = entry.expect("dir entry").path().join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        let t: toml::Table = text
            .parse()
            .unwrap_or_else(|e| panic!("{} does not parse: {e}", manifest.display()));
        if let Some(name) = t
            .get("package")
            .and_then(|p| p.get("name"))
            .and_then(toml::Value::as_str)
        {
            names.insert(name.to_owned());
        }
    }
    names
}

/// The `[[package]]` entries of [`lock_file`] that belong to the tool: all of them when the tool
/// is its own repository; inside a larger workspace, the tool's own packages and every entry
/// reachable from them through the lock's `dependencies` lists.
pub fn tool_lock_packages() -> Vec<toml::Table> {
    let lock: toml::Table = read_path(&lock_file())
        .parse()
        .unwrap_or_else(|e| panic!("{} does not parse: {e}", lock_file().display()));
    let all: Vec<toml::Table> = lock
        .get("package")
        .and_then(toml::Value::as_array)
        .expect("[[package]] entries")
        .iter()
        .filter_map(|p| p.as_table().cloned())
        .collect();
    if standalone_dir().is_none() {
        return all;
    }
    let field =
        |p: &toml::Table, k: &str| p.get(k).and_then(toml::Value::as_str).map(str::to_owned);
    let own = tool_package_names();
    let mut keep = vec![false; all.len()];
    let mut todo: Vec<usize> = (0..all.len())
        .filter(|&i| {
            field(&all[i], "source").is_none()
                && field(&all[i], "name").is_some_and(|n| own.contains(&n))
        })
        .collect();
    while let Some(i) = todo.pop() {
        if keep[i] {
            continue;
        }
        keep[i] = true;
        let deps = all[i]
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for dep in deps.iter().filter_map(toml::Value::as_str) {
            let mut words = dep.split_whitespace();
            let name = words.next().unwrap_or_default();
            let version = words.next();
            todo.extend((0..all.len()).filter(|&j| {
                !keep[j]
                    && field(&all[j], "name").as_deref() == Some(name)
                    && version.is_none_or(|v| field(&all[j], "version").as_deref() == Some(v))
            }));
        }
    }
    all.into_iter()
        .zip(keep)
        .filter_map(|(p, k)| k.then_some(p))
        .collect()
}

/// Read a file; panics naming the path.
pub fn read_path(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// Read a `/`-separated path under the repository root; panics naming the path.
pub fn read(rel: &str) -> String {
    let path = rel.split('/').fold(repo_root(), |acc, part| acc.join(part));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

/// The public instance's state snippet (MNT-017): the one tracked place outside the guide's
/// pages that names the instance's host and operator.
pub const INSTANCE_SNIPPET: &str = "docs/guide/snippets/public-instance.txt";

/// The host (the first token of letters, digits, dots and hyphens that holds a dot, trailing
/// punctuation removed) and the operator (the word after "run by ") of the snippet's sentence.
/// Panics with the file's name when either is missing.
pub fn public_instance() -> (String, String) {
    instance_of(&read(INSTANCE_SNIPPET))
}

/// The host and operator of a snippet text, as `public_instance` reads them.
pub fn instance_of(text: &str) -> (String, String) {
    let host = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .map(|t| t.trim_matches(|c| c == '.' || c == '-'))
        .find(|t| t.contains('.'))
        .unwrap_or_else(|| panic!("{INSTANCE_SNIPPET} names no host"));
    let op: String = text
        .split_once("run by ")
        .unwrap_or_else(|| panic!("{INSTANCE_SNIPPET} names no operator after \"run by \""))
        .1
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '-')
        .collect();
    assert!(!op.is_empty(), "{INSTANCE_SNIPPET} names no operator");
    (host.to_owned(), op)
}

/// The host without its first label: the domain the instance sits in.
pub fn registrable(host: &str) -> &str {
    host.split_once('.').map_or(host, |(_, rest)| rest)
}

#[cfg(test)]
mod tests {
    use super::{lock_file, repo_root, tool_root, toolchain_file, workspace_manifest};

    #[test]
    fn tool_root_holds_crates_folder() {
        assert!(
            tool_root().join("crates").is_dir(),
            "{}",
            tool_root().display()
        );
        assert_eq!(repo_root(), tool_root());
    }

    #[test]
    fn workspace_manifest_exists() {
        let m = workspace_manifest();
        let text = std::fs::read_to_string(&m).unwrap_or_else(|e| panic!("{}: {e}", m.display()));
        assert!(
            text.lines().any(|l| l.trim() == "[workspace]"),
            "{}",
            m.display()
        );
    }

    #[test]
    fn toolchain_file_exists() {
        assert!(toolchain_file().is_file(), "{}", toolchain_file().display());
    }

    #[test]
    fn lock_file_exists() {
        assert!(lock_file().is_file(), "{}", lock_file().display());
    }

    /// Whether `html` has a `<script>` without `src`, or an `on…=` handler attribute.
    fn inline_script(html: &str) -> Option<String> {
        let lower = html.to_ascii_lowercase();
        for (i, _) in lower.match_indices("<script") {
            let end = lower[i..].find('>').map_or(lower.len(), |e| i + e);
            if !lower[i..end].contains(" src=") {
                return Some(lower[i..end].to_owned());
            }
        }
        lower
            .split(|c: char| c.is_whitespace() || c == '<')
            .find(|w| {
                w.strip_prefix("on").is_some_and(|rest| {
                    let n = rest.chars().take_while(char::is_ascii_lowercase).count();
                    n > 0 && rest[n..].starts_with('=')
                })
            })
            .map(str::to_owned)
    }

    /// FTR-010: the site's pages load script only from same-origin files (the CSP forbids
    /// inline script and handlers; this keeps the templates from relying on either).
    #[test]
    fn templates_have_no_inline_script() {
        let mut stack = vec![repo_root().join("crates/sigillr-web/templates")];
        let mut seen = 0;
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("templates dir") {
                let path = entry.expect("entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|x| x == "html") {
                    let html = std::fs::read_to_string(&path).expect("template");
                    assert_eq!(inline_script(&html), None, "{}", path.display());
                    seen += 1;
                }
            }
        }
        assert!(seen > 0, "no templates found");
        assert!(inline_script("<script>x</script>").is_some());
        assert!(inline_script("<a onclick=\"x\">").is_some());
        assert!(inline_script("<script src=\"/a.js\" defer></script> once").is_none());
    }
}

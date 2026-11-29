//! sigillr-archtest: repository checks run as tests.

use std::path::PathBuf;

/// The repository root: two parents up from this crate's manifest directory.
pub fn repo_root() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    dir.parent()
        .and_then(|p| p.parent())
        .expect("crate sits two levels below the repository root")
        .to_path_buf()
}

/// Read a `/`-separated path under the repository root; panics naming the path.
pub fn read(rel: &str) -> String {
    let path = rel.split('/').fold(repo_root(), |acc, part| acc.join(part));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::repo_root;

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

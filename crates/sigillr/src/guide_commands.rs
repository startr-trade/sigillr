//! Guide check: every `sigillr` command and flag a page shows must exist in the command line.

use std::path::{Path, PathBuf};

/// The `sigillr ...` commands a Markdown text shows, with their 1-based line numbers: lines of
/// fenced code blocks (after joining `\` continuations and stripping a `$ ` or `> ` prompt) and
/// inline code spans that start with `sigillr `.
fn commands(text: &str) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut in_fence = false;
    let mut pending: Option<(usize, String)> = None;
    for (idx, line) in text.lines().enumerate() {
        let no = idx + 1;
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            pending = None;
            continue;
        }
        if in_fence {
            let (start, mut joined) = pending.take().unwrap_or((no, String::new()));
            let trimmed = line.trim_end();
            let (body, more) = match trimmed.strip_suffix('\\') {
                Some(body) => (body, true),
                None => (trimmed, false),
            };
            if !joined.is_empty() {
                joined.push(' ');
            }
            joined.push_str(body.trim());
            if more {
                pending = Some((start, joined));
                continue;
            }
            let cmd = joined
                .strip_prefix("$ ")
                .or_else(|| joined.strip_prefix("> "))
                .unwrap_or(&joined);
            if cmd.starts_with("sigillr ") {
                found.push((start, cmd.to_owned()));
            }
        } else {
            let pieces: Vec<&str> = line.split('`').collect();
            for (j, span) in pieces.iter().enumerate() {
                // Odd pieces sit between two ticks; the last piece has no closing tick.
                if j % 2 == 1 && j + 1 < pieces.len() && span.starts_with("sigillr ") {
                    found.push((no, (*span).to_owned()));
                }
            }
        }
    }
    found
}

fn is_word(token: &str) -> bool {
    let mut chars = token.chars();
    chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// One message per fault in the commands `text` shows, each prefixed with its line number.
pub(crate) fn check(text: &str, root: &clap::Command) -> Vec<String> {
    let mut root = root.clone();
    root.build();
    let mut faults = Vec::new();
    for (line, cmd) in commands(text) {
        let tokens: Vec<&str> = cmd.split_whitespace().skip(1).collect();
        let mut current = &root;
        let mut i = 0;
        while i < tokens.len() && current.has_subcommands() && is_word(tokens[i]) {
            if tokens[i] == "help" {
                break;
            }
            match current.find_subcommand(tokens[i]) {
                Some(sub) => current = sub,
                None => {
                    faults.push(format!("{line}: no such command: {}", tokens[i]));
                    break;
                }
            }
            i += 1;
        }
        for token in &tokens[i.min(tokens.len())..] {
            let flag = token.trim_start_matches('[');
            let Some(flag) = flag.strip_prefix("--") else {
                continue;
            };
            let flag = flag.split('=').next().unwrap_or("");
            let flag = flag.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '-'));
            if flag.is_empty() || flag == "help" || flag == "version" {
                continue;
            }
            if !current.get_arguments().any(|a| a.get_long() == Some(flag)) {
                faults.push(format!("{line}: no such flag: --{flag}"));
            }
        }
    }
    faults
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn guide_files() -> Vec<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read guide dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                if path.file_name().is_some_and(|n| n != "releases") {
                    walk(&path, out);
                }
            } else if path.extension().is_some_and(|e| e == "md") {
                out.push(path);
            }
        }
    }
    let root = repo_root();
    let mut files = Vec::new();
    walk(&root.join("docs/guide"), &mut files);
    files.push(root.join("README.md"));
    files.push(root.join("CONTRIBUTING.md"));
    files
}

#[test]
fn guide_shows_only_real_commands() {
    let root = crate::cli::command();
    let mut faults = Vec::new();
    for file in guide_files() {
        let text = std::fs::read_to_string(&file).expect("read page");
        for fault in check(&text, &root) {
            faults.push(format!("{}:{fault}", file.display()));
        }
    }
    assert!(
        faults.is_empty(),
        "guide shows commands the CLI lacks:\n{}",
        faults.join("\n")
    );
}

#[test]
fn guide_command_check_rejects_unknown_command_and_flag() {
    let root = crate::cli::command();
    assert_eq!(check("`sigillr serve --replica`", &root).len(), 1);
    assert_eq!(
        check("`sigillr serve --mirror`", &root),
        Vec::<String>::new()
    );
    assert_eq!(check("```sh\nsigillr frobnicate\n```", &root).len(), 1);
    assert_eq!(check("`sigillr registry verify --nope`", &root).len(), 1);
    assert_eq!(
        check(
            "```sh\n$ sigillr registry verify \\\n  --path x --signers y\n```",
            &root
        ),
        Vec::<String>::new()
    );
    for ok in [
        "`sigillr registry verify --path x --signers y`",
        "`sigillr oidc keys list`",
        "`sigillr --version`",
        "sigillr reads its configuration",
        "`sigillr namespaces=\"git\" ssh-ed25519 AAAA`",
    ] {
        assert_eq!(check(ok, &root), Vec::<String>::new(), "{ok}");
    }
}

#[test]
fn client_page_describes_only_released_behaviour() {
    let text = std::fs::read_to_string(repo_root().join("docs/guide/client-library.md"))
        .expect("read client page");
    let cmds: Vec<String> = commands(&text).into_iter().map(|(_, c)| c).collect();
    assert!(cmds.iter().all(|c| c == "sigillr sync"), "{cmds:?}");
    // FTR-002 released the mirror: the page links to how to run one and calls nothing planned
    assert!(!text.contains("planned") && !text.contains("no server yet"));
    for para in text.split("\n\n").filter(|p| p.contains("mirror(")) {
        assert!(
            para.contains("running-a-mirror.md") && !para.contains("```"),
            "mirror( outside the paragraph that links to the mirror page: {para}"
        );
    }
}

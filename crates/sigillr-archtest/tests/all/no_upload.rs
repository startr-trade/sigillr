//! FEAT-047 R-3: no route takes an uploaded image. The committed contract
//! (`crates/sigillr-api/openapi.json`) has no `multipart/form-data` or `image/*` request body,
//! and no source file under `crates/*/src` names `multipart` outside the one CSV upload below.
//! An identity's icon is generated from its user_id, never uploaded.
//!
//! The one multipart route is FTR-034's member batch preview, a CSV file of user_ids read from
//! memory: `multipart` may appear in code only inside [`CSV_UPLOAD`]'s handler, which never reads
//! a part's file name or media type, and every file input in the site's templates accepts only
//! CSV or plain text. Any other source naming `multipart` still fails.

use std::path::{Path, PathBuf};

use serde_json::Value;
use sigillr_archtest::repo_root;

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let path = e.expect("dir entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// Every media type of every `requestBody` in the document.
fn request_media_types(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                if k == "requestBody"
                    && let Some(content) = child.get("content").and_then(Value::as_object)
                {
                    out.extend(content.keys().cloned());
                }
                request_media_types(child, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|i| request_media_types(i, out)),
        _ => {}
    }
}

#[test]
fn no_image_upload_route() {
    let root = repo_root();
    let text = std::fs::read_to_string(root.join("crates/sigillr-api/openapi.json"))
        .expect("crates/sigillr-api/openapi.json");
    let doc: Value = serde_json::from_str(&text).expect("openapi.json is JSON");
    let mut types = Vec::new();
    request_media_types(&doc, &mut types);
    assert!(
        !types.is_empty(),
        "the contract has request bodies to check"
    );
    let bad: Vec<&String> = types
        .iter()
        .filter(|t| {
            let t = t.to_ascii_lowercase();
            t.starts_with("multipart/") || t.starts_with("image/")
        })
        .collect();
    assert!(
        bad.is_empty(),
        "upload request bodies in the contract: {bad:?}"
    );

    let mut files = Vec::new();
    for e in std::fs::read_dir(root.join("crates")).expect("crates/") {
        rust_files(&e.expect("entry").path().join("src"), &mut files);
    }
    assert!(files.len() > 50, "found the sources ({})", files.len());
    let naming: Vec<String> = files
        .iter()
        .filter(|p| {
            std::fs::read_to_string(p)
                .expect("source")
                .to_ascii_lowercase()
                .contains("multipart")
        })
        .map(|p| {
            // repository-relative with `/`, so the comparison holds on Windows too
            p.strip_prefix(&root)
                .unwrap_or(p)
                .display()
                .to_string()
                .replace('\\', "/")
        })
        .filter(|p| p != CSV_UPLOAD.0)
        .collect();
    assert!(naming.is_empty(), "sources naming multipart: {naming:?}");

    let src = std::fs::read_to_string(root.join(CSV_UPLOAD.0)).expect(CSV_UPLOAD.0);
    let problems = csv_upload_problems(&src);
    assert!(problems.is_empty(), "{}: {problems:?}", CSV_UPLOAD.0);

    let mut templates = Vec::new();
    for e in std::fs::read_dir(root.join("crates")).expect("crates/") {
        html_files(&e.expect("entry").path().join("templates"), &mut templates);
    }
    assert!(!templates.is_empty(), "found the templates");
    let mut inputs = Vec::new();
    for t in &templates {
        let text = std::fs::read_to_string(t).expect("template");
        for (i, line) in text.lines().enumerate() {
            if line.contains("type=\"file\"") && !accepts_only_text(line) {
                let rel = t.strip_prefix(&root).unwrap_or(t).display().to_string();
                inputs.push(format!("{rel}:{}", i + 1));
            }
        }
    }
    assert!(
        inputs.is_empty(),
        "file inputs that accept more than CSV or plain text: {inputs:?}"
    );
}

/// The one source allowed to name `multipart`, and the handler that may use it: FTR-034's member
/// batch preview, which reads a CSV of user_ids from memory.
const CSV_UPLOAD: (&str, &str) = (
    "crates/sigillr-web/src/pages/orgs.rs",
    "pub async fn batch_preview(",
);

/// What breaks the CSV exception in `src`: `multipart` in code outside the handler, or the
/// handler reading a part's file name or media type (an upload kept by type or name).
fn csv_upload_problems(src: &str) -> Vec<String> {
    let lines: Vec<&str> = src.lines().collect();
    let Some(start) = lines.iter().position(|l| l.contains(CSV_UPLOAD.1)) else {
        return vec![format!("no {}", CSV_UPLOAD.1)];
    };
    let end = start
        + lines[start..]
            .iter()
            .position(|l| *l == "}")
            .expect("the handler ends");
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let lower = code.to_ascii_lowercase();
        let inside = (start..=end).contains(&i);
        if lower.contains("multipart") && !inside {
            out.push(format!("line {}: multipart outside the CSV handler", i + 1));
        }
        if inside
            && (lower.contains(".content_type(")
                || lower.contains(".file_name(")
                || lower.contains("image"))
        {
            out.push(format!(
                "line {}: the CSV handler reads a part's type or name",
                i + 1
            ));
        }
    }
    out
}

/// Whether a template line's file input names an `accept` list of CSV and plain text only.
fn accepts_only_text(line: &str) -> bool {
    let Some(rest) = line.split("accept=\"").nth(1) else {
        return false;
    };
    let list = rest.split('"').next().unwrap_or_default();
    !list.is_empty()
        && list
            .split(',')
            .all(|t| matches!(t.trim(), ".csv" | "text/csv" | "text/plain"))
}

fn html_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries {
        let path = e.expect("dir entry").path();
        if path.is_dir() {
            html_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "html") {
            out.push(path);
        }
    }
}

#[test]
fn csv_upload_exception_is_narrow() {
    let ok = "x\npub async fn batch_preview(\n    mut form: axum::extract::Multipart,\n) {\n}\n";
    assert!(csv_upload_problems(ok).is_empty());
    let outside = format!("{ok}fn other(m: axum::extract::Multipart) {{}}\n");
    assert_eq!(csv_upload_problems(&outside).len(), 1);
    let typed = "pub async fn batch_preview(\n    let t = field.content_type();\n}\n";
    assert_eq!(csv_upload_problems(typed).len(), 1);
    assert!(accepts_only_text(
        r#"<input type="file" accept=".csv,text/csv,text/plain">"#
    ));
    assert!(!accepts_only_text(
        r#"<input type="file" accept=".csv,image/png">"#
    ));
    assert!(!accepts_only_text(r#"<input type="file">"#));
}

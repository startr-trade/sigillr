//! FEAT-047 R-3: no route takes an uploaded image. The committed contract
//! (`crates/sigillr-api/openapi.json`) has no `multipart/form-data` or `image/*` request body,
//! and no source file under `crates/*/src` names `multipart`. An identity's icon is generated
//! from its user_id, never uploaded.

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
        .map(|p| p.strip_prefix(&root).unwrap_or(p).display().to_string())
        .collect();
    assert!(naming.is_empty(), "sources naming multipart: {naming:?}");
}

//! `/registry.git`: a real `git clone` of the served URL, and the refusals at the route.

use axum::Router;
use axum::body::Body;
use http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use sigillr_api::registry_git;
use sigillr_model::UserId;
use sigillr_store::Register;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use time::macros::datetime;
use tower::ServiceExt;

async fn call(app: &Router, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let s = r.status();
    (
        s,
        r.into_body().collect().await.unwrap().to_bytes().to_vec(),
    )
}

fn git(args: &[&str]) -> String {
    let out = run_tool(std::process::Command::new("git").args(args), TOOL_TIMEOUT).expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[tokio::test]
async fn register_commits_record_key_and_bind_op() {
    let now = datetime!(2026-11-22 10:00:00 UTC);
    let tr = TempRegistry::new();
    let reg = tr.registry();
    let req = Register {
        user_id: UserId::from_registry("alice").unwrap(),
        ..register_request(1, now)
    };
    let c = reg.register(req, now).unwrap();

    let app = registry_git::router(reg.reader().clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await });

    let dest = tr.scratch("clone");
    let url = format!("http://127.0.0.1:{port}/registry.git");
    let d = dest.clone();
    let head = tokio::task::spawn_blocking(move || {
        let d = d.to_str().unwrap();
        git(&["clone", "-q", &url, d]);
        git(&["-C", d, "rev-parse", "HEAD"])
    })
    .await
    .unwrap();
    assert_eq!(head, c.commit.to_string());
}

#[tokio::test]
async fn registry_git_serves_only_the_six_shapes_over_get_and_head() {
    let tr = TempRegistry::new();
    let app = registry_git::router(tr.registry().reader().clone());
    let head = tr.registry().head().to_string();

    let (s, b) = call(&app, Method::GET, "/registry.git/HEAD").await;
    assert_eq!(
        (s, b.as_slice()),
        (StatusCode::OK, &b"ref: refs/heads/main\n"[..])
    );
    let (s, b) = call(&app, Method::GET, "/registry.git/info/refs").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        String::from_utf8(b).unwrap(),
        format!("{head}\trefs/heads/main\n")
    );
    let (s, _) = call(&app, Method::GET, "/registry.git/objects/info/packs").await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = call(&app, Method::HEAD, "/registry.git/HEAD").await;
    assert_eq!((s, b.len()), (StatusCode::OK, 0));

    let loose = format!("/registry.git/objects/{}/{}", &head[..2], &head[2..]);
    let (s, _) = call(&app, Method::GET, &loose).await;
    assert_eq!(s, StatusCode::OK);

    for p in [
        "config",
        "refs/heads/main",
        "packed-refs",
        "sigillr.lock",
        "objects/info/alternates",
        "objects/../config",
        "%2e%2e/config",
        "objects/%2e%2e/config",
        "objects/pack/..%2fconfig",
        "info/refs/x",
    ] {
        let (s, _) = call(&app, Method::GET, &format!("/registry.git/{p}")).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{p}");
    }
    let upper = format!(
        "/registry.git/objects/{}/{}",
        &head[..2],
        head[2..].to_uppercase()
    );
    if head[2..] != head[2..].to_uppercase() {
        assert_eq!(
            call(&app, Method::GET, &upper).await.0,
            StatusCode::NOT_FOUND
        );
    }
    for m in [Method::POST, Method::PUT, Method::DELETE] {
        let (s, _) = call(&app, m, "/registry.git/HEAD").await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    }
}

/// Writes a loose-object-shaped file of `n` patterned bytes and returns its URL path.
fn big_object(tr: &TempRegistry, n: usize) -> (String, std::path::PathBuf, Vec<u8>) {
    let (a, b) = ("ab", "cdef0123456789abcdef0123456789abcdef01");
    let dir = tr.registry().reader().path().join("objects").join(a);
    std::fs::create_dir_all(&dir).unwrap();
    let data: Vec<u8> = (0..n).map(|i| (i * 31 + i / 251) as u8).collect();
    let file = dir.join(b);
    std::fs::write(&file, &data).unwrap();
    (format!("/registry.git/objects/{a}/{b}"), file, data)
}

/// The process's open handles to `file`, read from `/proc/self/fd`, which only Linux has: the
/// handle checks below run on Linux only, the rest of each test everywhere (DEF-013).
#[cfg(target_os = "linux")]
fn open_fds_to(file: &std::path::Path) -> usize {
    let want = std::fs::canonicalize(file).unwrap();
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|t| *t == want)
        .count()
}

#[tokio::test]
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
async fn registry_git_streams_a_file_larger_than_the_buffer() {
    let tr = TempRegistry::new();
    let app = registry_git::router(tr.registry().reader().clone());
    let (uri, file, data) = big_object(&tr, 5 * 1024 * 1024 + 123);
    assert!(data.len() > 10 * registry_git::STREAM_BUFFER);
    let r = app
        .clone()
        .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-length"], data.len().to_string());
    let mut body = r.into_body();
    let mut got = Vec::new();
    let mut max_frame = 0;
    while let Some(f) = body.frame().await {
        if let Ok(d) = f.unwrap().into_data() {
            max_frame = max_frame.max(d.len());
            got.extend_from_slice(&d);
        }
    }
    assert!(got == data, "received bytes differ from the file");
    assert!(
        max_frame <= registry_git::STREAM_BUFFER,
        "frame {max_frame}"
    );
    drop(body);
    #[cfg(target_os = "linux")]
    assert_eq!(open_fds_to(&file), 0);
}

#[tokio::test]
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
async fn registry_git_head_gives_the_length_and_no_body() {
    let tr = TempRegistry::new();
    let app = registry_git::router(tr.registry().reader().clone());
    let (uri, file, data) = big_object(&tr, 3 * 1024 * 1024);
    let r = app
        .clone()
        .oneshot(Request::head(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(r.headers()["content-length"], data.len().to_string());
    assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
    #[cfg(target_os = "linux")]
    assert_eq!(open_fds_to(&file), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn registry_git_holds_no_file_handle_after_an_aborted_request() {
    let tr = TempRegistry::new();
    let app = registry_git::router(tr.registry().reader().clone());
    let (uri, file, _) = big_object(&tr, 4 * 1024 * 1024);
    let r = app
        .clone()
        .oneshot(Request::get(&uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let mut body = r.into_body();
    assert!(body.frame().await.is_some());
    assert_eq!(open_fds_to(&file), 1, "the handle is open while streaming");
    drop(body); // the client went away
    for _ in 0..100 {
        if open_fds_to(&file) == 0 {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("handle still open after the body was dropped");
}

/// Runs git in `dir` with no user or system configuration and a fixed identity.
fn git_in(dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    run_tool(
        std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("all_proxy")
            .env_remove("ALL_PROXY"),
        TOOL_TIMEOUT,
    )
    .expect("git runs")
}

fn git_ok(dir: &std::path::Path, args: &[&str]) -> String {
    let out = git_in(dir, args);
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// A static dumb-HTTP server over `git_dir` whose `objects/info/packs` answers `old_list` the
/// first time and the file on disk after that. Every other path is a file under `git_dir` or 404.
fn serve_dumb(
    git_dir: std::path::PathBuf,
    old_list: String,
    log: std::sync::Arc<std::sync::Mutex<Vec<(String, u16)>>>,
) -> u16 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let lists = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let git_dir = git_dir.clone();
            let old_list = old_list.clone();
            let log = log.clone();
            let lists = lists.clone();
            std::thread::spawn(move || {
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let line = String::from_utf8_lossy(&req);
                let target = line.split(' ').nth(1).unwrap_or("/").to_owned();
                let path = target.split('?').next().unwrap_or("/");
                let rel = path.trim_start_matches("/repo.git/");
                let body = if rel == "objects/info/packs" {
                    if lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                        Some(old_list.into_bytes())
                    } else {
                        std::fs::read(git_dir.join(rel)).ok()
                    }
                } else if rel.contains("..") {
                    None
                } else {
                    std::fs::read(git_dir.join(rel)).ok()
                };
                let code = if body.is_some() { 200 } else { 404 };
                log.lock().unwrap().push((rel.to_owned(), code));
                let body = body.unwrap_or_default();
                let head = format!(
                    "HTTP/1.1 {code} {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    if code == 200 { "OK" } else { "Not Found" },
                    body.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(&body);
            });
        }
    });
    port
}

#[test]
fn dumb_clone_fails_after_prune_and_is_retried() {
    if run_tool(
        std::process::Command::new("git").arg("--version"),
        TOOL_TIMEOUT,
    )
    .is_err()
    {
        eprintln!("skipped: dumb_clone_fails_after_prune_and_is_retried needs `git` on PATH");
        return;
    }
    let tmp = std::env::temp_dir().join(format!(
        "sigillr-dumb-clone-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let w = tmp.join("w");
    std::fs::create_dir_all(&w).unwrap();
    git_ok(&w, &["init", "-q", "-b", "main"]);

    // c1..c3 in a first pack; `base.txt` stays in every tree, so its blob is only in that pack.
    std::fs::write(w.join("base.txt"), "kept in every tree\n").unwrap();
    for i in 1..=3 {
        std::fs::write(w.join(format!("f{i}.txt")), format!("commit {i}\n")).unwrap();
        git_ok(&w, &["add", "."]);
        git_ok(&w, &["commit", "-q", "-m", &format!("c{i}")]);
    }
    git_ok(&w, &["repack", "-q", "-d"]);
    git_ok(&w, &["update-server-info"]);
    let old_list = std::fs::read_to_string(w.join(".git/objects/info/packs")).unwrap();

    // c4's objects: packed after the client read the list, their loose copies pruned.
    std::fs::write(w.join("f4.txt"), "commit 4\n").unwrap();
    git_ok(&w, &["add", "."]);
    git_ok(&w, &["commit", "-q", "-m", "c4"]);
    git_ok(&w, &["repack", "-q", "-d"]);

    // c5..c10 stay loose and are served.
    for i in 5..=10 {
        std::fs::write(w.join(format!("f{i}.txt")), format!("commit {i}\n")).unwrap();
        git_ok(&w, &["add", "."]);
        git_ok(&w, &["commit", "-q", "-m", &format!("c{i}")]);
    }
    git_ok(&w, &["update-server-info"]);
    let head = git_ok(&w, &["rev-parse", "HEAD"]);
    let new_list = std::fs::read_to_string(w.join(".git/objects/info/packs")).unwrap();
    assert_ne!(
        old_list, new_list,
        "the second pack is in the new list only"
    );

    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let port = serve_dumb(w.join(".git"), old_list, log.clone());
    let url = format!("http://127.0.0.1:{port}/repo.git");
    // git's dumb client reads the pack list once per clone, so the first clone, which read the
    // list before the pack existed, cannot find the pruned loose object.
    let first = git_in(&tmp, &["clone", "-q", &url, "copy"]);
    let listed = log
        .lock()
        .unwrap()
        .iter()
        .filter(|(p, _)| p == "objects/info/packs")
        .count();
    // The retry reads the current list and succeeds.
    let second = git_in(&tmp, &["clone", "-q", &url, "copy2"]);
    let cloned = if second.status.success() {
        git_ok(&tmp.join("copy2"), &["rev-parse", "HEAD"])
    } else {
        String::new()
    };
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(
        !first.status.success(),
        "the first dumb clone was expected to fail after a pruned loose object"
    );
    assert_eq!(listed, 1, "the first clone read the pack list once");
    assert!(
        second.status.success(),
        "the retried clone failed: {}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(cloned, head);
}

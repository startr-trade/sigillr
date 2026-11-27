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
    let out = std::process::Command::new("git")
        .args(args)
        .output()
        .expect("git");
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

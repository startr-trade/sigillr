//! The contract and cache-rule tests that need no database (FEAT-021 R-4).

use std::time::Duration;

use sigillr_api::cache::max_age;
use sigillr_model::{Bound, Fingerprint, Issuer, KeyRecord, KeyStatus, KeyType, KeyUsage, OpSeq};
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("a time")
}

fn key(not_before: OffsetDateTime, not_after: Option<OffsetDateTime>) -> KeyRecord {
    KeyRecord {
        fingerprint: Fingerprint::of_spki(b"spki"),
        key_type: KeyType::X509,
        usage: KeyUsage::Login,
        algorithm: "ecdsa-p256".to_owned(),
        public_key: String::new(),
        not_before,
        not_after,
        issuer: Issuer::SelfSigned,
        status: KeyStatus::Active,
        bound: Bound {
            at: not_before,
            op: OpSeq::FIRST,
        },
        binding_until: None,
        revoked: None,
        subkeys: Vec::new(),
    }
}

/// R-4 (unit): the lifetime is the configured one, cut to the next validity edge of any key.
#[test]
fn max_age_bounded_by_key_validity() {
    let cfg = Duration::from_secs(60);
    let t = now();
    let s = time::Duration::seconds;
    // No keys (a 404): the configured lifetime.
    assert_eq!(max_age(cfg, t, &[]), 60);
    // Valid for a year: the configured lifetime.
    let year = key(t - s(10), Some(t + time::Duration::days(365)));
    assert_eq!(max_age(cfg, t, &[&year]), 60);
    // Expires in 10 s: at most 10.
    let soon = key(t - s(10), Some(t + s(10)));
    assert_eq!(max_age(cfg, t, &[&year, &soon]), 10);
    // Becomes valid in 5.9 s: whole seconds, rounded down.
    let later = key(t + time::Duration::milliseconds(5_900), None);
    assert_eq!(max_age(cfg, t, &[&year, &later]), 5);
    // Edges already past do not count; no expiry does not count.
    let expired = key(t - s(100), Some(t - s(1)));
    let forever = key(t - s(100), None);
    assert_eq!(max_age(cfg, t, &[&expired, &forever]), 60);
    // An edge less than a second away: 0.
    let now_ish = key(t - s(1), Some(t + time::Duration::milliseconds(300)));
    assert_eq!(max_age(cfg, t, &[&now_ish]), 0);
}

async fn get(uri: &str) -> (http::StatusCode, http::HeaderMap, Vec<u8>) {
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let req = http::Request::get(uri)
        .body(axum::body::Body::empty())
        .expect("request");
    let r = sigillr_api::docs::router()
        .oneshot(req)
        .await
        .expect("response");
    let (status, headers) = (r.status(), r.headers().clone());
    let body = r.into_body().collect().await.expect("body").to_bytes();
    (status, headers, body.to_vec())
}

/// R-4: the contract describes exactly the routes, is served at `/openapi.json`, and is the
/// committed `openapi.json`.
#[tokio::test]
async fn openapi_matches_routes() {
    use std::collections::BTreeSet;
    let doc = sigillr_api::openapi();
    let mut described = BTreeSet::new();
    for (path, item) in &doc.paths.paths {
        for (method, op) in [
            ("GET", &item.get),
            ("PUT", &item.put),
            ("POST", &item.post),
            ("DELETE", &item.delete),
            ("OPTIONS", &item.options),
            ("HEAD", &item.head),
            ("PATCH", &item.patch),
            ("TRACE", &item.trace),
        ] {
            if op.is_some() {
                described.insert((method.to_owned(), path.clone()));
            }
        }
    }
    let routed: BTreeSet<(String, String)> = sigillr_api::route_table()
        .into_iter()
        .map(|(m, p)| (m.as_str().to_owned(), p.to_owned()))
        .collect();
    assert_eq!(described, routed, "openapi() and route_table() differ");

    let generated = serde_json::to_value(&doc).expect("serialise");
    let (status, headers, body) = get("/openapi.json").await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(headers["content-type"], "application/json");
    let served: serde_json::Value = serde_json::from_slice(&body).expect("JSON");
    assert_eq!(served, generated, "/openapi.json is not openapi()");

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi.json");
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    let committed: serde_json::Value = serde_json::from_str(&committed).unwrap_or_default();
    // The committed file is the merged contract (`sigillr_web::api::openapi()`): it must hold
    // every path of this crate's own contract unchanged.
    let same = generated["paths"]
        .as_object()
        .is_some_and(|ps| ps.iter().all(|(k, v)| committed["paths"].get(k) == Some(v)));
    if !same {
        let out = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("openapi.json");
        std::fs::write(&out, sigillr_api::openapi_json()).expect("write the generated contract");
        panic!(
            "crates/sigillr-api/openapi.json is not the generated contract; refresh it with \
             `cargo run -q -p sigillr -- openapi > crates/sigillr-api/openapi.json` \
             (the generated document is at {})",
            out.display()
        );
    }
}

/// The verifier contract: the committed `openapi-verifier.json` is this crate's own contract
/// (the lookups, the instance document and the interoperability routes such as the did:web
/// document), the file the transport clients for other languages are generated from.
#[test]
fn verifier_contract_is_committed() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/openapi-verifier.json");
    let committed = std::fs::read_to_string(path).unwrap_or_default();
    if committed != sigillr_api::openapi_json() {
        let out = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("openapi-verifier.json");
        std::fs::write(&out, sigillr_api::openapi_json()).expect("write the generated contract");
        panic!(
            "crates/sigillr-api/openapi-verifier.json is not the generated verifier contract; \
             refresh it with \
             `cargo run -q -p sigillr -- openapi-verifier > crates/sigillr-api/openapi-verifier.json` \
             (the generated document is at {})",
            out.display()
        );
    }
}

/// `/docs` loads only the vendored renderer, whose SHA-256 is the one in `assets/SHA256SUMS`.
#[tokio::test]
async fn docs_page_serves_vendored_renderer() {
    use sha2::{Digest, Sha256};
    let (status, headers, body) = get("/docs").await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(
        headers["content-security-policy"],
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'"
    );
    let html = String::from_utf8(body).expect("utf-8");
    let refs: Vec<&str> = html
        .split(['"', '\''])
        .filter(|s| s.starts_with('/') || s.contains("://"))
        .collect();
    assert_eq!(refs, ["/openapi.json", "/docs/redoc.js"], "{html}");
    assert!(!html.contains("://"), "{html}");
    assert_eq!(html.matches("<script").count(), 1, "{html}");

    let (status, headers, js) = get("/docs/redoc.js").await;
    assert_eq!(status, http::StatusCode::OK);
    assert!(
        headers["content-type"]
            .to_str()
            .expect("ascii")
            .starts_with("text/javascript")
    );
    let hex: String = Sha256::digest(&js)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sums = include_str!("../../assets/SHA256SUMS");
    let listed = sums
        .lines()
        .find_map(|l| l.strip_suffix("  redoc.standalone.js"))
        .expect("redoc.standalone.js in SHA256SUMS");
    assert_eq!(hex, listed, "the served renderer is not the vendored one");
    assert_eq!(js, sigillr_api::docs::REDOC_JS);
}

//! The committed contract (`crates/sigillr-api/openapi.json`) is the merged one: the lookup API
//! and the certificate host's JSON routes (FEAT-016 T13), the OIDC discovery document, JWKS and
//! client registration (FEAT-018), and the token endpoint and userinfo (FEAT-019), assembled by
//! `sigillr::contract::openapi()`.

use std::collections::BTreeSet;

fn described(doc: &utoipa::openapi::OpenApi) -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for (path, item) in &doc.paths.paths {
        for (m, op) in [
            ("GET", &item.get),
            ("PUT", &item.put),
            ("POST", &item.post),
            ("DELETE", &item.delete),
            ("PATCH", &item.patch),
        ] {
            if op.is_some() {
                out.insert((m.to_owned(), path.clone()));
            }
        }
    }
    out
}

/// R-1: every route of `sigillr_web::api::routes()`, of the lookup API's router and of the OIDC
/// provider's described routes is in the committed contract, which equals
/// `sigillr::contract::openapi()`.
#[test]
fn cert_host_routes_in_contract() {
    let merged = sigillr::contract::openapi();
    let in_contract = described(&merged);
    let routed: BTreeSet<(String, String)> = sigillr_web::api::route_table()
        .into_iter()
        .map(|(m, p)| (m.to_owned(), p))
        .chain(
            sigillr_api::route_table()
                .into_iter()
                .map(|(m, p)| (m.as_str().to_owned(), p.to_owned())),
        )
        .chain(
            sigillr_oidc::route_table()
                .into_iter()
                .map(|(m, p)| (m.to_owned(), p.to_owned())),
        )
        .collect();
    assert_eq!(in_contract, routed, "the contract and the routes differ");
    assert!(in_contract.contains(&("POST".to_owned(), "/signup".to_owned())));
    assert!(in_contract.contains(&("POST".to_owned(), "/oauth2/token".to_owned())));

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../sigillr-api/openapi.json");
    let committed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("committed contract"))
            .expect("JSON");
    let generated = serde_json::to_value(&merged).expect("serialise");
    assert_eq!(
        committed, generated,
        "openapi.json is stale; refresh it with `cargo run -q -p sigillr -- openapi > crates/sigillr-api/openapi.json`"
    );
}

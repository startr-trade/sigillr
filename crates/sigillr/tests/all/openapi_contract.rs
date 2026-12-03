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

/// MNT-006 T13: no two schemas of the documents the contract merges share a name with different
/// shapes (a merge keeps one, so the contract would describe a route with another's body).
#[test]
fn contract_schema_names_are_unique() {
    let mut seen: std::collections::BTreeMap<String, serde_json::Value> = Default::default();
    let mut clashes = Vec::new();
    for part in sigillr::contract::parts() {
        let Some(components) = part.components else {
            continue;
        };
        for (name, schema) in components.schemas {
            let shape = serde_json::to_value(&schema).expect("serialise");
            match seen.get(&name) {
                Some(earlier) if *earlier != shape => clashes.push(name.clone()),
                Some(_) => {}
                None => {
                    seen.insert(name, shape);
                }
            }
        }
    }
    assert!(
        clashes.is_empty(),
        "schemas named alike with different shapes (rename one): {clashes:?}"
    );
    assert!(seen.contains_key("KeyRenewDone"), "{:?}", seen.keys());
}

/// FEAT-027 R-1: the user's authorisations are in the contract, `GET` (the list) and `DELETE`
/// (the revoke, with its `204` and `404`), and routed by the provider.
#[test]
fn account_authorisations_in_openapi() {
    let merged = sigillr::contract::openapi();
    let in_contract = described(&merged);
    for (m, p) in [
        ("GET", "/v1/me/authorisations"),
        ("DELETE", "/v1/me/authorisations/{client_id}"),
    ] {
        assert!(
            in_contract.contains(&(m.to_owned(), p.to_owned())),
            "{m} {p} is not in the contract"
        );
        assert!(
            sigillr_oidc::route_table().contains(&(m, p)),
            "{m} {p} is not routed"
        );
    }
    let doc = serde_json::to_value(&merged).expect("serialise");
    let revoke = &doc["paths"]["/v1/me/authorisations/{client_id}"]["delete"]["responses"];
    assert!(revoke.get("204").is_some(), "{revoke}");
    assert!(revoke.get("404").is_some(), "{revoke}");
    let schemas = &doc["components"]["schemas"];
    assert!(schemas.get("AuthorisationList").is_some());
    let item = &schemas["AuthorisationJson"]["properties"];
    for field in [
        "client_id",
        "client_name",
        "scopes",
        "consented_at",
        "last_used_at",
    ] {
        assert!(item.get(field).is_some(), "{field} missing: {item}");
    }
}

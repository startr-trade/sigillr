//! FEAT-018 R-1: the discovery document advertises only the code flow with PKCE S256 and the
//! openid and offline_access scopes, and the JWKS holds the token-signing keys and nothing
//! private. Over the real listener and the binary's service. Needs PostgreSQL: `make test-pg`.

mod support;

use serde_json::Value;
use sigillr_testkit::TEST_ORIGIN;
use support::oidc::{OidcTestClient, RpKind};
use support::{Options, TestServer};

/// Every string anywhere in `v`.
fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            out.push(k.clone());
            strings(x, out);
        }),
        _ => {}
    }
}

fn str_list(v: &Value) -> Vec<&str> {
    v.as_array()
        .unwrap_or_else(|| panic!("not an array: {v}"))
        .iter()
        .map(|x| x.as_str().expect("a string"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn discovery_advertises_code_flow_pkce_openid_only() {
    let server = TestServer::start().await;
    let client = server.public();

    let res = client.get_json("/.well-known/openid-configuration").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(
        res.header("cache-control")
            .is_some_and(|c| c.contains("max-age=3600")),
        "discovery Cache-Control: {:?}",
        res.header("cache-control")
    );
    assert_eq!(res.header("access-control-allow-origin"), Some("*"));
    let d = res.json();

    assert_eq!(d["issuer"], TEST_ORIGIN);
    assert_eq!(str_list(&d["response_types_supported"]), ["code"]);
    let grants = str_list(&d["grant_types_supported"]);
    assert!(!grants.is_empty());
    assert!(
        grants
            .iter()
            .all(|g| ["authorization_code", "refresh_token"].contains(g)),
        "grant types: {grants:?}"
    );
    assert_eq!(str_list(&d["code_challenge_methods_supported"]), ["S256"]);
    assert_eq!(
        str_list(&d["scopes_supported"]),
        ["openid", "offline_access"]
    );
    assert_eq!(
        d["jwks_uri"],
        format!("{TEST_ORIGIN}/oauth2/jwks.json"),
        "the JWKS is on the public host"
    );
    let mut all = Vec::new();
    strings(&d, &mut all);
    for word in ["profile", "email", "phone", "address"] {
        assert!(
            !all.iter().any(|s| s.contains(word)),
            "{word} appears in discovery: {d}"
        );
    }
    let obj = d.as_object().expect("an object");
    for (k, v) in obj
        .iter()
        .filter(|(k, _)| k.ends_with("_alg_values_supported"))
    {
        for alg in str_list(v) {
            assert!(alg != "none" && !alg.starts_with("HS"), "{k} offers {alg}");
        }
    }

    let res = client.get_json("/oauth2/jwks.json").await;
    assert_eq!(res.status, 200, "{}", res.body);
    assert!(
        res.header("cache-control")
            .is_some_and(|c| c.contains("max-age=3600")),
        "JWKS Cache-Control: {:?}",
        res.header("cache-control")
    );
    assert_eq!(res.header("access-control-allow-origin"), Some("*"));
    let jwks = res.json();
    let keys = jwks["keys"].as_array().expect("keys");
    let algs: Vec<&str> = keys
        .iter()
        .map(|k| k["alg"].as_str().expect("alg"))
        .collect();
    assert_eq!(
        algs.iter().filter(|a| **a == "ES256").count(),
        1,
        "one ES256 key: {jwks}"
    );
    assert_eq!(
        algs.iter().filter(|a| **a == "RS256").count(),
        1,
        "one RS256 key: {jwks}"
    );
    for k in keys {
        assert!(k["kid"].as_str().is_some_and(|s| !s.is_empty()), "kid: {k}");
        assert_eq!(k["use"], "sig", "use: {k}");
        for private in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(k.get(private).is_none(), "private member {private}: {k}");
        }
    }
}

/// FTR-009 R-4: discovery advertises PAR (public host, and its mTLS alias on the certificate
/// host) and the end-session endpoint (certificate host), and each URL is served on its host.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PostgreSQL: make test-pg"]
async fn discovery_advertises_par_and_end_session() {
    let s = TestServer::start().await;
    let d = s
        .public()
        .get_json("/.well-known/openid-configuration")
        .await
        .json();
    let par = d["pushed_authorization_request_endpoint"]
        .as_str()
        .expect("PAR endpoint");
    assert_eq!(
        par,
        format!("{TEST_ORIGIN}/oauth2/par"),
        "PAR on the public host"
    );
    let alias = d["mtls_endpoint_aliases"]["pushed_authorization_request_endpoint"]
        .as_str()
        .expect("PAR alias");
    let cert_token = d["mtls_endpoint_aliases"]["token_endpoint"]
        .as_str()
        .expect("token alias");
    assert_eq!(
        alias,
        cert_token.replace("/oauth2/token", "/oauth2/par"),
        "the PAR alias is on the certificate host"
    );
    let end = d["end_session_endpoint"].as_str().expect("end session");
    assert_eq!(
        end,
        cert_token.replace("/oauth2/token", "/oauth2/logout"),
        "end session on the certificate host"
    );
    assert_eq!(d["require_pushed_authorization_requests"], false);

    // Each advertised URL is served on its own host.
    let rp = OidcTestClient::new(s.addr, RpKind::Public).await;
    let res = rp.push_to(par, &[], None).await;
    assert_eq!(res.status, 401, "public PAR without a client: {}", res.body);
    let res = rp.push_to(alias, &[], None).await;
    assert_eq!(res.status, 401, "PAR alias without a client: {}", res.body);
    let path = url::Url::parse(end).expect("URL").path().to_owned();
    let res = s.client(Some("s1")).get(&path).await;
    assert_eq!(res.status, 400, "logout without a hint: {}", res.body);

    drop(s);
    let s =
        TestServer::start_with_env(Options::default(), &[("SIGILLR_REQUIRE_PAR", "true")]).await;
    let d = s
        .public()
        .get_json("/.well-known/openid-configuration")
        .await
        .json();
    assert_eq!(d["require_pushed_authorization_requests"], true);
}

//! OIDC test helpers (FEAT-019): an operator clients file, and a relying party that uses only
//! the discovery document and standard parameters ([`OidcTestClient`]).

use std::path::PathBuf;

use sigillr_oidc::pkce::challenge_of;
use url::Url;

/// The public test client's id.
pub const PUBLIC_CLIENT: &str = "spa";
/// The confidential test client's id.
pub const CONFIDENTIAL_CLIENT: &str = "server";
/// The redirect URI both test clients register.
pub const REDIRECT: &str = "https://rp.example/cb";

/// A clients file with the public client `spa` and, with `confidential_jwks`, the confidential
/// client `server` (`self_signed_tls_client_auth` over that JWK set). Kept alive by the
/// returned directory.
pub fn clients_file(confidential_jwks: Option<&serde_json::Value>) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let file = dir.path().join("clients.yaml");
    let mut yaml = format!(
        "clients:\n\
         \x20 - client_id: {PUBLIC_CLIENT}\n\
         \x20   client_name: Single page app\n\
         \x20   client_type: public\n\
         \x20   token_endpoint_auth_method: none\n\
         \x20   redirect_uris: [{REDIRECT}]\n"
    );
    if let Some(jwks) = confidential_jwks {
        yaml.push_str(&format!(
            "\x20 - client_id: {CONFIDENTIAL_CLIENT}\n\
             \x20   client_name: Server app\n\
             \x20   client_type: confidential\n\
             \x20   token_endpoint_auth_method: self_signed_tls_client_auth\n\
             \x20   redirect_uris: [{REDIRECT}]\n\
             \x20   jwks: {jwks}\n"
        ));
    }
    std::fs::write(&file, yaml).expect("clients file");
    (dir, file)
}

/// A PKCE verifier (43 unreserved characters) for test number `n`.
pub fn verifier(n: u8) -> String {
    format!("{:0>43}", format!("verifier-{n}"))
}

/// The path and query of an authorisation request for `client`, with PKCE S256 of `verifier`,
/// `state=st`, `nonce=nn` and the `extra` parameters (an empty value removes one).
pub fn authorize_path(client: &str, verifier: &str, extra: &[(&str, &str)]) -> String {
    let challenge = challenge_of(verifier);
    let mut params: Vec<(String, String)> = [
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("scope", "openid"),
        ("state", "st"),
        ("nonce", "nn"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    for (k, v) in extra {
        params.retain(|(pk, _)| pk != k);
        if !v.is_empty() {
            params.push(((*k).to_owned(), (*v).to_owned()));
        }
    }
    let url = Url::parse_with_params("https://x.invalid/oauth2/authorize", &params).expect("url");
    format!("{}?{}", url.path(), url.query().unwrap_or_default())
}

/// The query parameters of a redirect `Location`, which must go to [`REDIRECT`].
pub fn redirect_params(location: &str) -> std::collections::HashMap<String, String> {
    let url = Url::parse(location).expect("absolute Location");
    assert!(location.starts_with(REDIRECT), "{location}");
    url.query_pairs().into_owned().collect()
}

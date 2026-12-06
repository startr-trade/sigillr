//! OIDC test helpers (FEAT-019): an operator clients file, and a relying party that uses only
//! the discovery document and standard parameters ([`OidcTestClient`]); FTR-009 adds pushed
//! authorisation requests and RP-initiated logout.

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

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};

use data_encoding::BASE64URL_NOPAD as URL_SAFE_NO_PAD;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use rustls::{ClientConfig, RootCertStore};
use sigillr_oidc::{Alg, Jwk, JwkSet, verify_compact};
use sigillr_pki::{PrivateKey, PublicKey, parse_client_cert};

use super::TestCa;
use super::client::{CERT_HOST, CertClient, PUBLIC_HOST};

/// The JWK set of fixture `name`'s certificate key (a confidential client's registered key).
pub fn jwks_of(name: &str) -> serde_json::Value {
    let cert = parse_client_cert(&TestCa::presented(name)).expect("fixture parses");
    let key = PublicKey::from_spki_der(&cert.spki_der).expect("supported key");
    serde_json::to_value(JwkSet {
        keys: vec![Jwk::from_public(&key, Alg::ES256)],
    })
    .expect("JWK set")
}

/// One answer of the token endpoint or userinfo.
#[derive(Debug)]
pub struct OidcAnswer {
    /// The status.
    pub status: u16,
    /// The `WWW-Authenticate` header, if any.
    pub www_authenticate: Option<String>,
    /// The `Cache-Control` header, if any.
    pub cache_control: Option<String>,
    /// The `Retry-After` header, if any.
    pub retry_after: Option<String>,
    /// The body.
    pub body: String,
}

impl OidcAnswer {
    /// The body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }
}

/// How the relying party authenticates.
#[derive(Debug, Clone, Copy)]
pub enum RpKind {
    /// A public client: PKCE and DPoP, on the public host.
    Public,
    /// A confidential client: `self_signed_tls_client_auth` with fixture `identity`'s
    /// certificate, on the certificate host's alias.
    Confidential(&'static str),
}

/// A relying party that uses only the discovery document and standard parameters.
pub struct OidcTestClient {
    http: reqwest::Client,
    port: u16,
    /// The client id.
    pub client_id: &'static str,
    /// How it authenticates.
    pub kind: RpKind,
    /// The discovery document.
    pub discovery: serde_json::Value,
    /// The DPoP key (a public client's).
    pub dpop_key: PrivateKey,
    jti: AtomicU32,
}

impl OidcTestClient {
    /// A relying party of the server at `addr`, reading discovery first.
    pub async fn new(addr: SocketAddr, kind: RpKind) -> OidcTestClient {
        let mut roots = RootCertStore::empty();
        roots.add(TestCa::root()).expect("root");
        let builder = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots);
        let (tls, client_id) = match kind {
            RpKind::Public => (builder.with_no_client_auth(), PUBLIC_CLIENT),
            RpKind::Confidential(name) => (
                builder
                    .with_client_auth_cert(TestCa::chain(name), TestCa::key(name))
                    .expect("client identity"),
                CONFIDENTIAL_CLIENT,
            ),
        };
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .resolve(PUBLIC_HOST, addr)
            .resolve(CERT_HOST, addr)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        let mut rp = OidcTestClient {
            http,
            port: addr.port(),
            client_id,
            kind,
            discovery: serde_json::Value::Null,
            dpop_key: PrivateKey::generate_p256().expect("DPoP key"),
            jti: AtomicU32::new(0),
        };
        let url = rp.reach(&format!(
            "https://{PUBLIC_HOST}/.well-known/openid-configuration"
        ));
        let res = rp.http.get(url).send().await.expect("discovery");
        assert_eq!(res.status(), 200);
        rp.discovery =
            serde_json::from_str(&res.text().await.expect("body")).expect("discovery JSON");
        rp
    }

    /// `url` (a configured URL, no port) with the server's port, to send to.
    fn reach(&self, url: &str) -> String {
        let mut u = Url::parse(url).expect("url");
        u.set_port(Some(self.port)).expect("port");
        u.to_string()
    }

    fn endpoint(&self, name: &str) -> String {
        let alias = &self.discovery["mtls_endpoint_aliases"][name];
        match self.kind {
            RpKind::Confidential(_) if alias.is_string() => alias.as_str().unwrap().to_owned(),
            _ => self.discovery[name].as_str().expect("endpoint").to_owned(),
        }
    }

    /// The token endpoint this client uses (the alias for a confidential client).
    pub fn token_endpoint(&self) -> String {
        self.endpoint("token_endpoint")
    }

    /// The userinfo endpoint this client uses.
    pub fn userinfo_endpoint(&self) -> String {
        self.endpoint("userinfo_endpoint")
    }

    /// The path and query of an authorisation request on the authorisation endpoint
    /// (PKCE S256 of `verifier`, `state=st`, `nonce` and `extra`).
    pub fn authorize_path(&self, verifier: &str, nonce: &str, extra: &[(&str, &str)]) -> String {
        let ep = Url::parse(self.discovery["authorization_endpoint"].as_str().unwrap()).unwrap();
        assert_eq!(ep.path(), "/oauth2/authorize");
        let mut all = vec![("nonce", nonce)];
        all.extend_from_slice(extra);
        authorize_path(self.client_id, verifier, &all)
    }

    /// Drives the authorisation with `person` (the browser and its certificate): approves the
    /// screen if shown, and returns the code from the `303` without following it.
    pub async fn authorize(&self, person: &CertClient, verifier: &str, nonce: &str) -> String {
        self.authorize_with(person, verifier, nonce, &[]).await
    }

    /// [`Self::authorize`] with `extra` request parameters (FEAT-020: `scope`).
    pub async fn authorize_with(
        &self,
        person: &CertClient,
        verifier: &str,
        nonce: &str,
        extra: &[(&str, &str)],
    ) -> String {
        let res = person
            .get(&self.authorize_path(verifier, nonce, extra))
            .await;
        let res = if res.status == 200 {
            let txn = hidden(&res.body, "txn");
            let csrf = hidden(&res.body, "csrf");
            let form = format!("txn={txn}&csrf={csrf}&decision=approve");
            person
                .post_form("/oauth2/authorize/decision", &form, false)
                .await
        } else {
            res
        };
        assert_eq!(res.status, 303, "{}", res.body);
        let q = redirect_params(res.location.as_deref().expect("Location"));
        assert_eq!(q["state"], "st");
        assert_eq!(q["iss"], self.discovery["issuer"].as_str().unwrap());
        q.get("code")
            .unwrap_or_else(|| panic!("no code: {q:?}"))
            .clone()
    }

    /// A DPoP proof for `method` `htu` with this client's key (or `key`), and `ath` of
    /// `access_token`.
    pub fn proof(
        &self,
        method: &str,
        htu: &str,
        access_token: Option<&str>,
        key: Option<&PrivateKey>,
        iat: i64,
    ) -> String {
        let key = key.unwrap_or(&self.dpop_key);
        let mut jwk = Jwk::from_public(&key.public_key().unwrap(), Alg::ES256);
        jwk.kid = None;
        let header = serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk});
        let n = self.jti.fetch_add(1, Ordering::SeqCst);
        let mut claims = serde_json::json!({
            "jti": format!("proof-{n}-{}", URL_SAFE_NO_PAD.encode(&sigillr_pki::crypto::random_bytes::<8>())),
            "htm": method, "htu": htu, "iat": iat,
        });
        if let Some(at) = access_token {
            claims["ath"] = sigillr_oidc::dpop::ath_of(at).into();
        }
        let b = |v: &serde_json::Value| URL_SAFE_NO_PAD.encode(&serde_json::to_vec(v).unwrap());
        let input = format!("{}.{}", b(&header), b(&claims));
        let sig = URL_SAFE_NO_PAD.encode(&key.sign(input.as_bytes()).unwrap());
        format!("{input}.{sig}")
    }

    async fn answer(req: reqwest::RequestBuilder) -> OidcAnswer {
        let res = req.send().await.expect("request");
        let status = res.status().as_u16();
        let header = |n: &str| {
            res.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let www_authenticate = header("www-authenticate");
        let cache_control = header("cache-control");
        let retry_after = header("retry-after");
        OidcAnswer {
            status,
            www_authenticate,
            cache_control,
            retry_after,
            body: res.text().await.expect("body"),
        }
    }

    /// The PAR endpoint this client uses (the certificate host's alias for a confidential
    /// client), FTR-009.
    pub fn par_endpoint(&self) -> String {
        self.endpoint("pushed_authorization_request_endpoint")
    }

    /// POSTs `form` to `url` (a configured URL) with, if given, a `DPoP` header.
    pub async fn push_to(
        &self,
        url: &str,
        form: &[(String, String)],
        dpop: Option<String>,
    ) -> OidcAnswer {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut req = self
            .http
            .post(self.reach(url))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        if let Some(p) = dpop {
            req = req.header("DPoP", p);
        }
        Self::answer(req).await
    }

    /// The parameters of an authorisation request of this client (PKCE S256 of `verifier`,
    /// `state=st`, `nonce=nn`, then `extra`: an empty value removes one), as a form.
    pub fn request_form(&self, verifier: &str, extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let path = authorize_path(self.client_id, verifier, extra);
        let url = Url::parse(&format!("https://x.invalid{path}")).expect("url");
        url.query_pairs().into_owned().collect()
    }

    /// Pushes an authorisation request (FTR-009) to this client's PAR endpoint; with `dpop`, a
    /// public client sends a proof of its key made at `iat`.
    pub async fn push(
        &self,
        verifier: &str,
        extra: &[(&str, &str)],
        dpop: bool,
        iat: i64,
    ) -> OidcAnswer {
        let ep = self.par_endpoint();
        let proof = dpop.then(|| self.proof("POST", &ep, None, None, iat));
        self.push_to(&ep, &self.request_form(verifier, extra), proof)
            .await
    }

    /// The path of the authorisation endpoint with `client_id`, `request_uri` and the `extra`
    /// front-channel parameters (FTR-009).
    pub fn reference_path(&self, request_uri: &str, extra: &[(&str, &str)]) -> String {
        let mut params = vec![("client_id", self.client_id), ("request_uri", request_uri)];
        params.extend_from_slice(extra);
        let url =
            Url::parse_with_params("https://x.invalid/oauth2/authorize", &params).expect("url");
        format!("{}?{}", url.path(), url.query().unwrap_or_default())
    }

    /// Brings `request_uri` to the authorisation endpoint with `person`, approving the screen if
    /// it is shown; returns the last answer (a `303` on success).
    pub async fn authorize_with_reference(
        &self,
        person: &CertClient,
        request_uri: &str,
        extra: &[(&str, &str)],
    ) -> super::client::Answer {
        let res = person.get(&self.reference_path(request_uri, extra)).await;
        if res.status == 200 && res.body.contains("name=\"txn\"") {
            let txn = hidden(&res.body, "txn");
            let csrf = hidden(&res.body, "csrf");
            let form = format!("txn={txn}&csrf={csrf}&decision=approve");
            return person
                .post_form("/oauth2/authorize/decision", &form, false)
                .await;
        }
        res
    }

    /// Exchanges `code` with `verifier`; a public client sends a DPoP proof made at `iat`.
    pub async fn exchange(&self, code: &str, verifier: &str, iat: i64) -> OidcAnswer {
        let proof = matches!(self.kind, RpKind::Public)
            .then(|| self.proof("POST", &self.token_endpoint(), None, None, iat));
        self.exchange_with(code, verifier, proof.as_deref()).await
    }

    /// Exchanges `code` with `verifier`, sending `proof` as the `DPoP` header when given
    /// (DEF-046: a `dpop_exempt` client may send none).
    pub async fn exchange_with(
        &self,
        code: &str,
        verifier: &str,
        proof: Option<&str>,
    ) -> OidcAnswer {
        let ep = self.token_endpoint();
        let form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", REDIRECT),
            // Public clients and mTLS clients name themselves (RFC 6749 §3.2.1, RFC 8705 §2).
            ("client_id", self.client_id),
        ];
        let body = Url::parse_with_params("https://x.invalid/", &form)
            .unwrap()
            .query()
            .unwrap()
            .to_owned();
        let mut req = self
            .http
            .post(self.reach(&ep))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        if let Some(proof) = proof {
            req = req.header("DPoP", proof);
        }
        Self::answer(req).await
    }

    /// Refreshes with `refresh_token` (FEAT-020) and, if given, `scope`; a public client sends a
    /// DPoP proof made at `iat` with its key, or with `key`.
    pub async fn refresh(
        &self,
        refresh_token: &str,
        scope: Option<&str>,
        key: Option<&PrivateKey>,
        iat: i64,
    ) -> OidcAnswer {
        let ep = self.token_endpoint();
        let mut form = vec![
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", self.client_id),
        ];
        if let Some(scope) = scope {
            form.push(("scope", scope));
        }
        let body = Url::parse_with_params("https://x.invalid/", &form)
            .unwrap()
            .query()
            .unwrap()
            .to_owned();
        let mut req = self
            .http
            .post(self.reach(&ep))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        if matches!(self.kind, RpKind::Public) {
            req = req.header("DPoP", self.proof("POST", &ep, None, key, iat));
        }
        Self::answer(req).await
    }

    /// A refresh request that also names `resource` (RFC 8707), with a fresh DPoP proof for a
    /// public client (MNT-006).
    pub async fn refresh_for_resource(
        &self,
        refresh_token: &str,
        resource: &str,
        iat: i64,
    ) -> OidcAnswer {
        let ep = self.token_endpoint();
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", self.client_id),
            ("resource", resource),
        ];
        let body = Url::parse_with_params("https://x.invalid/", &form)
            .unwrap()
            .query()
            .unwrap()
            .to_owned();
        let mut req = self
            .http
            .post(self.reach(&ep))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        if matches!(self.kind, RpKind::Public) {
            req = req.header("DPoP", self.proof("POST", &ep, None, None, iat));
        }
        Self::answer(req).await
    }

    /// Calls `url` (a configured URL) with `authorization` and, if given, a `DPoP` header.
    pub async fn call(&self, url: &str, authorization: &str, dpop: Option<&str>) -> OidcAnswer {
        let mut req = self
            .http
            .get(self.reach(url))
            .header(AUTHORIZATION, authorization);
        if let Some(p) = dpop {
            req = req.header("DPoP", p);
        }
        Self::answer(req).await
    }

    /// Validates an ID token as Core §3.1.3.7 says (signature against JWKS, `iss`, `aud`,
    /// `exp`, `nonce`) at `now`, and returns its claims.
    pub async fn validate_id_token(
        &self,
        id_token: &str,
        nonce: &str,
        now: i64,
    ) -> serde_json::Value {
        let jwks_url = self.reach(self.discovery["jwks_uri"].as_str().unwrap());
        let jwks: JwkSet = self
            .http
            .get(jwks_url)
            .send()
            .await
            .expect("jwks")
            .text()
            .await
            .map(|t| serde_json::from_str(&t).expect("jwks JSON"))
            .expect("jwks body");
        let (_, claims) = verify_compact(id_token, &jwks, &[Alg::ES256, Alg::RS256], Some("JWT"))
            .expect("signature");
        assert_eq!(claims["iss"], self.discovery["issuer"]);
        assert_eq!(claims["aud"], self.client_id);
        assert!(claims["exp"].as_i64().unwrap() > now);
        assert_eq!(claims["nonce"], nonce);
        claims
    }
}

/// The value of the hidden field `name` in `html`.
pub fn hidden(html: &str, name: &str) -> String {
    let marker = format!("name=\"{name}\" value=\"");
    let at = html
        .find(&marker)
        .unwrap_or_else(|| panic!("no {name} in {html}"))
        + marker.len();
    html[at..].split('"').next().expect("value").to_owned()
}

/// The claims of a JWT, unverified (to read an access token in a test).
pub fn jwt_claims(token: &str) -> serde_json::Value {
    let p = token.split('.').nth(1).expect("a JWT");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p.as_bytes()).expect("base64url")).expect("JSON")
}

/// The ID token of a `200` code exchange (FTR-009).
pub fn id_token_of(exchange: &OidcAnswer) -> String {
    assert_eq!(exchange.status, 200, "{}", exchange.body);
    exchange.json()["id_token"]
        .as_str()
        .expect("id_token")
        .to_owned()
}

/// The path of the end-session endpoint with `id_token_hint`, and `post_logout_redirect_uri`
/// and `state` when given (FTR-009).
pub fn logout_path(hint: Option<&str>, redirect: Option<&str>, state: Option<&str>) -> String {
    let mut params = Vec::new();
    if let Some(h) = hint {
        params.push(("id_token_hint", h));
    }
    if let Some(r) = redirect {
        params.push(("post_logout_redirect_uri", r));
    }
    if let Some(s) = state {
        params.push(("state", s));
    }
    let url = Url::parse_with_params("https://x.invalid/oauth2/logout", &params).expect("url");
    match url.query() {
        Some(q) if !q.is_empty() => format!("/oauth2/logout?{q}"),
        _ => "/oauth2/logout".to_owned(),
    }
}

/// `text` with the HTML escapes a template writes undone (a browser's reading of an attribute).
pub fn unescape(text: &str) -> String {
    text.replace("&#x2f;", "/")
        .replace("&#47;", "/")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

//! An HTTPS client of the certificate host presenting one fixture certificate, or none. It
//! trusts only the test root, resolves the test hosts to the server's port, uses Sigillr's own
//! crypto provider, and never follows redirects.

use std::net::{IpAddr, SocketAddr};

use reqwest::StatusCode;
use reqwest::header::{ACCEPT, CONTENT_TYPE, LOCATION};
use rustls::{ClientConfig, RootCertStore};

use super::TestCa;

/// The public host's name (the test registry's origin).
pub const PUBLIC_HOST: &str = "sigillr.test";
/// The certificate host's name.
pub const CERT_HOST: &str = "login.sigillr.test";

/// One answer, read whole.
#[derive(Debug)]
pub struct Answer {
    /// The status.
    pub status: StatusCode,
    /// The `Location` header, if any.
    pub location: Option<String>,
    /// The `Retry-After` header, if any.
    pub retry_after: Option<String>,
    /// The `Cache-Control` header, if any.
    pub cache_control: Option<String>,
    /// The body.
    pub body: String,
}

impl Answer {
    /// The body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }

    /// The `error` code of a JSON refusal.
    pub fn error(&self) -> String {
        self.json()["error"].as_str().unwrap_or_default().to_owned()
    }
}

/// A client presenting one certificate (or none) to the certificate host.
pub struct CertClient {
    http: reqwest::Client,
    base: String,
}

impl CertClient {
    /// A client of the server at `addr` presenting fixture `identity`'s chain, or no certificate.
    pub fn new(addr: SocketAddr, identity: Option<&str>) -> CertClient {
        CertClient::with_source(addr, identity, None)
    }

    /// [`CertClient::new`], connecting from the local address `source` (FEAT-048: on Linux the
    /// whole of `127.0.0.0/8` is local, so `127.0.0.2` is a second client).
    pub fn from_source(addr: SocketAddr, identity: Option<&str>, source: IpAddr) -> CertClient {
        CertClient::with_source(addr, identity, Some(source))
    }

    fn with_source(addr: SocketAddr, identity: Option<&str>, source: Option<IpAddr>) -> CertClient {
        let mut roots = RootCertStore::empty();
        roots.add(TestCa::root()).expect("root");
        let builder = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots);
        let tls = match identity {
            Some(name) => builder
                .with_client_auth_cert(TestCa::chain(name), TestCa::key(name))
                .expect("client identity"),
            None => builder.with_no_client_auth(),
        };
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .resolve(PUBLIC_HOST, addr)
            .resolve(CERT_HOST, addr)
            .redirect(reqwest::redirect::Policy::none())
            .local_address(source)
            .build()
            .expect("client");
        CertClient {
            http,
            base: format!("https://{CERT_HOST}:{}", addr.port()),
        }
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Answer {
        let res = req.send().await.expect("request");
        let status = res.status();
        let location = res
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let header = |name: &str| {
            res.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        };
        let retry_after = header("retry-after");
        let cache_control = header("cache-control");
        let body = res.text().await.expect("body");
        Answer {
            status,
            location,
            retry_after,
            cache_control,
            body,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// `GET path`, asking for HTML.
    pub async fn get(&self, path: &str) -> Answer {
        self.send(self.http.get(self.url(path))).await
    }

    /// `GET path`, asking for JSON.
    pub async fn get_json(&self, path: &str) -> Answer {
        self.send(
            self.http
                .get(self.url(path))
                .header(ACCEPT, "application/json"),
        )
        .await
    }

    /// `GET path`, asking for JSON, with one extra request header.
    pub async fn get_json_with(&self, path: &str, name: &str, value: &str) -> Answer {
        self.send(
            self.http
                .get(self.url(path))
                .header(ACCEPT, "application/json")
                .header(name, value),
        )
        .await
    }

    /// `POST path` with a JSON body, asking for JSON. A sign-up that is accepted is followed by
    /// one login, which publishes it under the harness's `SIGILLR_PROVISIONAL_CONFIRM_AFTER=0s`
    /// (FTR-022); [`CertClient::post_json_raw`] leaves it provisional.
    pub async fn post_json(&self, path: &str, body: serde_json::Value) -> Answer {
        let res = self.post_json_raw(path, body).await;
        if path == "/signup" && res.status == 201 {
            self.publish_after_sign_up().await;
        }
        res
    }

    /// `POST path` with a JSON body, asking for JSON, and nothing after it.
    pub async fn post_json_raw(&self, path: &str, body: serde_json::Value) -> Answer {
        self.send(
            self.http
                .post(self.url(path))
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json")
                .body(body.to_string()),
        )
        .await
    }

    /// The login after a sign-up that publishes it (FTR-022).
    async fn publish_after_sign_up(&self) {
        let me = self.get_json("/v1/me/keys").await;
        assert_eq!(
            me.status, 200,
            "the login after sign-up publishes it: {}",
            me.body
        );
    }

    /// `POST path` with an urlencoded form body (already encoded), as the browser's same-origin
    /// form post; with `json` it asks for a JSON answer.
    pub async fn post_form(&self, path: &str, form: &str, json: bool) -> Answer {
        let mut req = self
            .http
            .post(self.url(path))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("sec-fetch-site", "same-origin")
            .body(form.to_owned());
        if json {
            req = req.header(ACCEPT, "application/json");
        }
        let res = self.send(req).await;
        // FTR-022: an accepted sign-up form lands on `/me/2fa` (303) or answers 201.
        if path == "/signup" && (res.status == 201 || res.status == 303) {
            let me = self.get_json("/v1/me/keys").await;
            if me.status == 200 {
                return res;
            }
        }
        res
    }

    /// `DELETE path`, asking for JSON, with `headers` (none: a command-line client).
    pub async fn delete_with(&self, path: &str, headers: &[(&str, &str)]) -> Answer {
        let mut req = self
            .http
            .delete(self.url(path))
            .header(ACCEPT, "application/json");
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        self.send(req).await
    }

    /// `method path` with a JSON body, asking for JSON (FEAT-046: `PUT` and `DELETE` with a
    /// body).
    pub async fn send_json(&self, method: &str, path: &str, body: serde_json::Value) -> Answer {
        let method = reqwest::Method::from_bytes(method.as_bytes()).expect("a method");
        self.send(
            self.http
                .request(method, self.url(path))
                .header(CONTENT_TYPE, "application/json")
                .header(ACCEPT, "application/json")
                .body(body.to_string()),
        )
        .await
    }

    /// This client's origin, `https://<certificate host>:<port>`, as a browser names it.
    pub fn origin(&self) -> &str {
        &self.base
    }

    /// `POST path` with a raw body of `content_type` (a multipart upload, FTR-034).
    pub async fn post_body(&self, path: &str, content_type: &str, body: Vec<u8>) -> Answer {
        self.send(
            self.http
                .post(self.url(path))
                .header(CONTENT_TYPE, content_type)
                .header("sec-fetch-site", "same-origin")
                .body(body),
        )
        .await
    }

    /// `POST path` with an urlencoded form body (already encoded) and the headers a browser
    /// sends with a same-origin form post: `Sec-Fetch-Site: same-origin` and `Origin: origin`.
    pub async fn post_form_from(&self, path: &str, form: &str, origin: &str) -> Answer {
        let res = self
            .send(
                self.http
                    .post(self.url(path))
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header("sec-fetch-site", "same-origin")
                    .header("origin", origin)
                    .body(form.to_owned()),
            )
            .await;
        // FTR-022: an accepted sign-up form is published by the next login.
        if path == "/signup" && res.status == 303 {
            let _ = self.get_json("/v1/me/keys").await;
        }
        res
    }
}

/// The value of the hidden `csrf` field of the form posting to `action` in `html`.
pub fn csrf_for(html: &str, action: &str) -> String {
    let form = html
        .find(&format!("action=\"{action}\""))
        .unwrap_or_else(|| panic!("no form posting to {action}: {html}"));
    let rest = &html[form..];
    let at = rest.find("name=\"csrf\" value=\"").expect("csrf field") + 19;
    rest[at..].split('"').next().expect("token").to_owned()
}

/// The value of the first hidden `csrf` field in `html`.
pub fn first_csrf(html: &str) -> String {
    let at = html.find("name=\"csrf\" value=\"").expect("csrf field") + 19;
    html[at..].split('"').next().expect("token").to_owned()
}

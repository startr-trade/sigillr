//! An HTTPS client of the public host (no client certificate) that keeps the answer's headers:
//! the OIDC discovery, JWKS and registration endpoints live there (FEAT-018).

use std::net::SocketAddr;

use reqwest::StatusCode;
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap};
use rustls::{ClientConfig, RootCertStore};

use super::TestCa;
use super::client::{CERT_HOST, PUBLIC_HOST};

/// One answer, read whole, with its headers.
#[derive(Debug)]
pub struct PublicAnswer {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: String,
}

impl PublicAnswer {
    /// The body as JSON.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }

    /// The text of header `name`, if any.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// A client of the public host.
pub struct PublicClient {
    http: reqwest::Client,
    base: String,
}

impl PublicClient {
    /// A client of the server at `addr`, presenting no certificate.
    pub fn new(addr: SocketAddr) -> PublicClient {
        let mut roots = RootCertStore::empty();
        roots.add(TestCa::root()).expect("root");
        let tls = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .resolve(PUBLIC_HOST, addr)
            .resolve(CERT_HOST, addr)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        PublicClient {
            http,
            base: format!("https://{PUBLIC_HOST}:{}", addr.port()),
        }
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> PublicAnswer {
        let res = req.send().await.expect("request");
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.text().await.expect("body");
        PublicAnswer {
            status,
            headers,
            body,
        }
    }

    /// `GET path`, asking for JSON.
    pub async fn get_json(&self, path: &str) -> PublicAnswer {
        self.send(
            self.http
                .get(format!("{}{path}", self.base))
                .header(ACCEPT, "application/json"),
        )
        .await
    }

    /// `POST path` with a JSON body and, if given, `Authorization: Bearer <bearer>`.
    pub async fn post_json(
        &self,
        path: &str,
        bearer: Option<&str>,
        body: serde_json::Value,
    ) -> PublicAnswer {
        let mut req = self
            .http
            .post(format!("{}{path}", self.base))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .body(body.to_string());
        if let Some(token) = bearer {
            req = req.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        self.send(req).await
    }
}

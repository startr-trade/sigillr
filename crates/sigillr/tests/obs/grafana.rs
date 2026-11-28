//! The Grafana HTTP client and its token (FTR-007 T4). The token is held only in [`Secret`]
//! and goes out only in the `Authorization` header; no error, finding or log line is built from
//! headers, and an `http` URL is refused unless the host is loopback.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use reqwest::{Method, StatusCode};
use rustls::{ClientConfig, RootCertStore};
use serde::Deserialize;
use url::Url;

/// A credential: `Debug` prints `Secret(***)`; there is no `Display` and no `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(s: impl Into<String>) -> Secret {
        Secret(s.into())
    }

    /// The credential, for the `Authorization` header only.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

/// How the check signs in to Grafana.
#[derive(Debug, Clone)]
pub enum Auth {
    /// The local stack's `admin`/`admin`.
    Basic { user: String, password: Secret },
    /// A service-account token.
    Bearer(Secret),
}

/// A Grafana to check.
#[derive(Debug, Clone)]
pub struct GrafanaTarget {
    pub url: Url,
    pub auth: Auth,
}

pub const ENV_URL: &str = "SIGILLR_OBS_GRAFANA_URL";
pub const ENV_TOKEN_FILE: &str = "SIGILLR_OBS_GRAFANA_TOKEN_FILE";
pub const ENV_TOKEN: &str = "SIGILLR_OBS_GRAFANA_TOKEN";

/// The target named by `SIGILLR_OBS_GRAFANA_URL` and the token in
/// `SIGILLR_OBS_GRAFANA_TOKEN_FILE` (read first, trimmed) or `SIGILLR_OBS_GRAFANA_TOKEN`.
pub fn target_from_env() -> Result<GrafanaTarget, GrafanaError> {
    target_from_vars(|k| std::env::var(k).ok())
}

/// [`target_from_env`] over any variable source.
pub fn target_from_vars(
    var: impl Fn(&str) -> Option<String>,
) -> Result<GrafanaTarget, GrafanaError> {
    let set = |k: &str| var(k).filter(|v| !v.trim().is_empty());
    let raw = set(ENV_URL).ok_or_else(|| GrafanaError::BadUrl(format!("set {ENV_URL}")))?;
    let url = Url::parse(raw.trim())
        .map_err(|e| GrafanaError::BadUrl(format!("{ENV_URL} is not a URL: {e}")))?;
    let token = match set(ENV_TOKEN_FILE) {
        Some(path) => {
            let text = std::fs::read_to_string(path.trim()).map_err(|e| {
                GrafanaError::BadUrl(format!("cannot read {ENV_TOKEN_FILE}: {}", e.kind()))
            })?;
            text.trim().to_owned()
        }
        None => set(ENV_TOKEN)
            .map(|t| t.trim().to_owned())
            .unwrap_or_default(),
    };
    if token.is_empty() {
        return Err(GrafanaError::BadUrl(format!(
            "set {ENV_TOKEN_FILE} or {ENV_TOKEN} (a Viewer service-account token)"
        )));
    }
    Ok(GrafanaTarget {
        url,
        auth: Auth::Bearer(Secret(token)),
    })
}

/// What went wrong talking to Grafana: paths and statuses only, never a header or a URL with
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrafanaError {
    BadUrl(String),
    Unauthorized { path: String },
    Status { path: String, status: u16 },
    Transport { path: String, reason: String },
    Body { path: String, reason: String },
}

impl fmt::Display for GrafanaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GrafanaError::BadUrl(m) => write!(f, "{m}"),
            GrafanaError::Unauthorized { path } => {
                write!(f, "Grafana refused the credentials (401/403) at {path}")
            }
            GrafanaError::Status { path, status } => write!(f, "{path}: HTTP {status}"),
            GrafanaError::Transport { path, reason } => write!(f, "{path}: {reason}"),
            GrafanaError::Body { path, reason } => write!(f, "{path}: unreadable answer: {reason}"),
        }
    }
}

/// A datasource Grafana has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datasource {
    pub uid: String,
    /// Grafana's type: `prometheus`, `loki`, `tempo`, …
    pub kind: String,
    pub is_default: bool,
}

#[derive(Deserialize)]
struct RawDatasource {
    uid: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(rename = "isDefault", default)]
    is_default: bool,
}

/// A `POST /api/ds/query` body: each query is the JSON Grafana takes for its datasource.
#[derive(Debug, Clone)]
pub struct DsQuery {
    pub queries: Vec<serde_json::Value>,
    pub from: String,
    pub to: String,
}

/// A `POST /api/ds/query` answer.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QueryResult {
    #[serde(default)]
    pub results: BTreeMap<String, RefResult>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RefResult {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub frames: Vec<Frame>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Frame {
    #[serde(default)]
    pub schema: Option<Schema>,
    #[serde(default)]
    pub data: FrameData,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Schema {
    #[serde(default)]
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Field {
    #[serde(rename = "type", default)]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FrameData {
    #[serde(default)]
    pub values: Vec<Vec<serde_json::Value>>,
}

impl RefResult {
    /// Whether any non-time field of any frame holds a number.
    pub fn has_number(&self) -> bool {
        self.frames.iter().any(|fr| {
            fr.data.values.iter().enumerate().any(|(i, col)| {
                let is_time = fr
                    .schema
                    .as_ref()
                    .and_then(|s| s.fields.get(i))
                    .and_then(|f| f.kind.as_deref())
                    == Some("time");
                !is_time && col.iter().any(serde_json::Value::is_number)
            })
        })
    }

    /// The numbers of the non-time fields of every frame.
    pub fn numbers(&self) -> Vec<f64> {
        let mut out = Vec::new();
        for fr in &self.frames {
            for (i, col) in fr.data.values.iter().enumerate() {
                let is_time = fr
                    .schema
                    .as_ref()
                    .and_then(|s| s.fields.get(i))
                    .and_then(|f| f.kind.as_deref())
                    == Some("time");
                if !is_time {
                    out.extend(col.iter().filter_map(serde_json::Value::as_f64));
                }
            }
        }
        out
    }

    /// Whether any frame has at least one row.
    pub fn has_rows(&self) -> bool {
        self.frames
            .iter()
            .any(|fr| fr.data.values.first().is_some_and(|c| !c.is_empty()))
    }
}

/// A Grafana HTTP API client.
pub struct Grafana {
    http: reqwest::Client,
    base: Url,
    auth: Auth,
}

fn is_loopback(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        None => false,
    }
}

/// The system roots, on the workspace's rustls provider.
fn tls() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    roots.add_parsable_certificates(found.certs);
    ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

impl Grafana {
    /// A client of `target`; an `http` URL is refused unless the host is loopback.
    pub fn new(target: GrafanaTarget) -> Result<Grafana, GrafanaError> {
        let url = target.url;
        match url.scheme() {
            "https" => {}
            "http" if is_loopback(&url) => {}
            "http" => {
                return Err(GrafanaError::BadUrl(format!(
                    "{} must be https unless the host is loopback, so the token never travels in cleartext",
                    url.host_str().unwrap_or("the Grafana URL")
                )));
            }
            other => {
                return Err(GrafanaError::BadUrl(format!(
                    "the Grafana URL scheme must be https, not {other}"
                )));
            }
        }
        if url.host_str().is_none() {
            return Err(GrafanaError::BadUrl(
                "the Grafana URL has no host".to_owned(),
            ));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(GrafanaError::BadUrl(
                "put the credential in the token, not the Grafana URL".to_owned(),
            ));
        }
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| GrafanaError::BadUrl(e.without_url().to_string()))?;
        Ok(Grafana {
            http,
            base: url,
            auth: target.auth,
        })
    }

    /// The base URL (no credential is ever in it).
    pub fn base(&self) -> &Url {
        &self.base
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base.as_str().trim_end_matches('/'))
    }

    /// Sends `method path` with `body` and returns the status and the body bytes; 401 and 403
    /// are [`GrafanaError::Unauthorized`].
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<(StatusCode, Vec<u8>), GrafanaError> {
        let mut req = self
            .http
            .request(method, self.url(path))
            .header(reqwest::header::ACCEPT, "application/json");
        req = match &self.auth {
            Auth::Basic { user, password } => req.basic_auth(user, Some(password.expose())),
            Auth::Bearer(t) => req.bearer_auth(t.expose()),
        };
        if let Some(b) = body {
            let bytes = serde_json::to_vec(b).map_err(|e| GrafanaError::Body {
                path: path.to_owned(),
                reason: e.to_string(),
            })?;
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes);
        }
        let transport = |e: reqwest::Error| GrafanaError::Transport {
            path: path.to_owned(),
            reason: e.without_url().to_string(),
        };
        let res = req.send().await.map_err(transport)?;
        let status = res.status();
        if matches!(status.as_u16(), 401 | 403) {
            return Err(GrafanaError::Unauthorized {
                path: path.to_owned(),
            });
        }
        let bytes = res.bytes().await.map_err(transport)?;
        Ok((status, bytes.to_vec()))
    }

    fn json<T: serde::de::DeserializeOwned>(path: &str, body: &[u8]) -> Result<T, GrafanaError> {
        serde_json::from_slice(body).map_err(|e| GrafanaError::Body {
            path: path.to_owned(),
            reason: e.to_string(),
        })
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T, GrafanaError> {
        let (status, body) = self.send(Method::GET, path, None).await?;
        if !status.is_success() {
            return Err(GrafanaError::Status {
                path: path.to_owned(),
                status: status.as_u16(),
            });
        }
        Self::json(path, &body)
    }

    /// `GET /api/health`.
    pub async fn health(&self) -> Result<(), GrafanaError> {
        self.get_json::<serde_json::Value>("/api/health")
            .await
            .map(|_| ())
    }

    /// `GET /api/datasources`.
    pub async fn datasources(&self) -> Result<Vec<Datasource>, GrafanaError> {
        let raw: Vec<RawDatasource> = self.get_json("/api/datasources").await?;
        Ok(raw
            .into_iter()
            .map(|d| Datasource {
                uid: d.uid,
                kind: d.kind,
                is_default: d.is_default,
            })
            .collect())
    }

    /// `GET /api/dashboards/uid/{uid}`: the stored dashboard, or `None` when Grafana has none.
    pub async fn dashboard(&self, uid: &str) -> Result<Option<serde_json::Value>, GrafanaError> {
        let path = format!("/api/dashboards/uid/{uid}");
        let (status, body) = self.send(Method::GET, &path, None).await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(GrafanaError::Status {
                path,
                status: status.as_u16(),
            });
        }
        let v: serde_json::Value = Self::json(&path, &body)?;
        Ok(Some(v["dashboard"].clone()))
    }

    /// `POST /api/dashboards/db` with `overwrite: true` and `id: null`.
    pub async fn put_dashboard(&self, json: &serde_json::Value) -> Result<(), GrafanaError> {
        let mut d = json.clone();
        d["id"] = serde_json::Value::Null;
        let body = serde_json::json!({ "dashboard": d, "overwrite": true });
        let path = "/api/dashboards/db";
        let (status, _) = self.send(Method::POST, path, Some(&body)).await?;
        if !status.is_success() {
            return Err(GrafanaError::Status {
                path: path.to_owned(),
                status: status.as_u16(),
            });
        }
        Ok(())
    }

    /// `POST /api/ds/query`. A query Grafana answers with an error status but a `results` body
    /// (a query that does not parse) comes back as that body, so its `error` can be reported.
    pub async fn query(&self, q: &DsQuery) -> Result<QueryResult, GrafanaError> {
        let body = serde_json::json!({ "queries": q.queries, "from": q.from, "to": q.to });
        let path = "/api/ds/query";
        let (status, bytes) = self.send(Method::POST, path, Some(&body)).await?;
        if status.is_success() {
            return Self::json(path, &bytes);
        }
        match serde_json::from_slice::<QueryResult>(&bytes) {
            Ok(r) if !r.results.is_empty() => Ok(r),
            _ => Err(GrafanaError::Status {
                path: path.to_owned(),
                status: status.as_u16(),
            }),
        }
    }

    /// `GET /api/datasources/proxy/uid/{uid}/{path_and_query}`.
    pub async fn proxy_get(
        &self,
        ds_uid: &str,
        path_and_query: &str,
    ) -> Result<serde_json::Value, GrafanaError> {
        let path = format!(
            "/api/datasources/proxy/uid/{ds_uid}/{}",
            path_and_query.trim_start_matches('/')
        );
        self.get_json(&path).await
    }

    /// Local test only: a Viewer service account and a token for it.
    pub async fn create_viewer_token(&self, name: &str) -> Result<Secret, GrafanaError> {
        let path = "/api/serviceaccounts";
        let body = serde_json::json!({ "name": name, "role": "Viewer" });
        let (status, bytes) = self.send(Method::POST, path, Some(&body)).await?;
        if !status.is_success() {
            return Err(GrafanaError::Status {
                path: path.to_owned(),
                status: status.as_u16(),
            });
        }
        let account: serde_json::Value = Self::json(path, &bytes)?;
        let id = account["id"].as_u64().ok_or_else(|| GrafanaError::Body {
            path: path.to_owned(),
            reason: "no service account id".to_owned(),
        })?;
        let path = format!("/api/serviceaccounts/{id}/tokens");
        let body = serde_json::json!({ "name": name });
        let (status, bytes) = self.send(Method::POST, &path, Some(&body)).await?;
        if !status.is_success() {
            return Err(GrafanaError::Status {
                path,
                status: status.as_u16(),
            });
        }
        let token: serde_json::Value = Self::json(&path, &bytes)?;
        let key = token["key"].as_str().ok_or_else(|| GrafanaError::Body {
            path: path.clone(),
            reason: "no token key".to_owned(),
        })?;
        Ok(Secret(key.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn install() {
        sigillr_pki::provider::install_default_provider();
    }

    #[test]
    fn secret_debug_is_redacted() {
        let s = Secret::new("glsa_topsecret");
        assert_eq!(format!("{s:?}"), "Secret(***)");
        let t = GrafanaTarget {
            url: Url::parse("https://grafana.example").unwrap(),
            auth: Auth::Bearer(s.clone()),
        };
        assert!(!format!("{t:?}").contains("topsecret"), "{t:?}");
        let b = Auth::Basic {
            user: "admin".into(),
            password: s,
        };
        assert!(!format!("{b:?}").contains("topsecret"), "{b:?}");
    }

    #[test]
    fn http_refused_unless_loopback() {
        install();
        let t = |u: &str| GrafanaTarget {
            url: Url::parse(u).unwrap(),
            auth: Auth::Bearer(Secret::new("x")),
        };
        for ok in [
            "https://grafana.example",
            "http://127.0.0.1:3000",
            "http://localhost:3000/",
            "http://[::1]:3000",
        ] {
            assert!(Grafana::new(t(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "http://grafana.example",
            "http://10.0.0.1:3000",
            "ftp://grafana.example",
        ] {
            let e = Grafana::new(t(bad))
                .err()
                .unwrap_or_else(|| panic!("{bad} accepted"));
            assert!(matches!(e, GrafanaError::BadUrl(_)), "{bad}: {e:?}");
        }
    }

    #[test]
    fn target_from_env_prefers_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("token");
        std::fs::write(&file, "  from-file\n").unwrap();
        let file = file.to_string_lossy().into_owned();
        let vars = |file: Option<String>, token: Option<&'static str>| {
            move |k: &str| match k {
                ENV_URL => Some("https://grafana.example/".to_owned()),
                ENV_TOKEN_FILE => file.clone(),
                ENV_TOKEN => token.map(str::to_owned),
                _ => None,
            }
        };
        let t = target_from_vars(vars(Some(file.clone()), Some("from-env"))).unwrap();
        assert_eq!(t.url.as_str(), "https://grafana.example/");
        match t.auth {
            Auth::Bearer(s) => assert_eq!(s.expose(), "from-file"),
            Auth::Basic { .. } => panic!("bearer expected"),
        }
        let t = target_from_vars(vars(None, Some("from-env"))).unwrap();
        match t.auth {
            Auth::Bearer(s) => assert_eq!(s.expose(), "from-env"),
            Auth::Basic { .. } => panic!("bearer expected"),
        }
        let e = target_from_vars(vars(None, None)).unwrap_err();
        assert!(e.to_string().contains(ENV_TOKEN_FILE), "{e}");
        let e = target_from_vars(|_| None).unwrap_err();
        assert_eq!(e.to_string(), format!("set {ENV_URL}"));
    }
}

//! The client registry (ADR-0003, RFC 7591): operator clients from `SIGILLR_CLIENTS_FILE`, and
//! clients registered through Dynamic Client Registration ([`crate::dcr`]) in the private store.
//!
//! Every client, from either source, goes through [`validate`]:
//!
//! - `token_endpoint_auth_method = none` makes a public client, any other method a confidential
//!   one; a `client_type` that contradicts the method is refused. Shared secrets
//!   (`client_secret_basic`, `client_secret_post`, `client_secret_jwt`) are not offered; an absent
//!   method is RFC 7591's default, `client_secret_basic`, so it is refused too.
//! - `private_key_jwt` and `self_signed_tls_client_auth` need `jwks` with EC P-256 or RSA keys of
//!   at least 2048 bits; `tls_client_auth` needs `tls_client_auth_subject_dn`.
//! - `redirect_uris` are non-empty, absolute, without a fragment, `https`, or `http` only on the
//!   loopback address `127.0.0.1` (ADR-0003), with no `*` anywhere.
//! - `grant_types` is a subset of `authorization_code` and `refresh_token` (default
//!   `authorization_code`); `response_types` is `["code"]`; `id_token_signed_response_alg` is
//!   ES256 (the default) or RS256.
//! - `client_name` is required, at most 64 characters, and passes the email and phone check
//!   (FEAT-013), since the consent screen shows it.
//! - `backchannel_logout_uri` (FEAT-028), if given, is absolute, without a fragment or `*`, and
//!   passes [`crate::ssrf::check_uri`]: `https` to a public host, or `http` to a loopback host
//!   only when private targets are allowed (`SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS`, tests and
//!   kind). It is used exactly as registered.
//! - `post_logout_redirect_uris` (FTR-009), if given, are absolute, without a fragment or `*`,
//!   `https`, or `http` on `127.0.0.1` only for a confidential client (RP-Initiated Logout
//!   §3.1). They match only exactly ([`post_logout_matches`]).
//! - `require_pushed_authorization_requests` (FTR-009, RFC 9126 §6) defaults to `false`.
//! - `dpop_exempt` (DEF-046, ADR-0047) is read only from the operator file, and only on a public
//!   client without the `refresh_token` grant; elsewhere the file is refused. It is never echoed.
//! - Unknown members are dropped. `allowed_resources` (the access-token audiences) is read only
//!   from the operator file.

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};
use sigillr_model::Clock;
use sigillr_private::{OidcClientRow, PrivateError, PrivateStore};
use url::Url;

use crate::dcr::InitialToken;
use crate::jwks::JwkSet;
use crate::jws::Alg;

/// The longest client name, in characters.
pub const MAX_CLIENT_NAME: usize = 64;

/// A client id.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClientId(pub String);

impl ClientId {
    /// The id's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether a client can keep a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientType {
    /// It authenticates at the token endpoint (mTLS or `private_key_jwt`).
    Confidential,
    /// A browser or native app: PKCE and DPoP, no client authentication.
    Public,
}

impl ClientType {
    /// `confidential` or `public`.
    pub fn as_str(self) -> &'static str {
        match self {
            ClientType::Confidential => "confidential",
            ClientType::Public => "public",
        }
    }
}

/// How a client authenticates at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMethod {
    /// No authentication: a public client.
    None,
    /// A JWT signed with a key from the client's `jwks` (RFC 7523).
    PrivateKeyJwt,
    /// mTLS with a CA-issued certificate whose subject DN is registered (RFC 8705).
    TlsClientAuth,
    /// mTLS with a self-signed certificate whose key is in the client's `jwks` (RFC 8705).
    SelfSignedTlsClientAuth,
}

impl AuthMethod {
    /// The RFC 7591 name.
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::None => "none",
            AuthMethod::PrivateKeyJwt => "private_key_jwt",
            AuthMethod::TlsClientAuth => "tls_client_auth",
            AuthMethod::SelfSignedTlsClientAuth => "self_signed_tls_client_auth",
        }
    }
}

/// A grant type the provider offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantType {
    /// `authorization_code`.
    AuthorizationCode,
    /// `refresh_token`.
    RefreshToken,
}

impl GrantType {
    /// The RFC 7591 name.
    pub fn as_str(self) -> &'static str {
        match self {
            GrantType::AuthorizationCode => "authorization_code",
            GrantType::RefreshToken => "refresh_token",
        }
    }
}

/// Where a client was registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientSource {
    /// The operator's clients file.
    Operator,
    /// Dynamic Client Registration.
    Dcr,
}

/// A registered client, validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    pub client_id: ClientId,
    pub client_name: String,
    pub client_type: ClientType,
    pub auth_method: AuthMethod,
    pub redirect_uris: Vec<Url>,
    pub jwks: Option<JwkSet>,
    pub tls_client_auth_subject_dn: Option<String>,
    pub id_token_alg: Alg,
    pub grant_types: Vec<GrantType>,
    pub allowed_resources: Vec<Url>,
    pub source: ClientSource,
    /// Where back-channel logout tokens are POSTed (FEAT-028); `None`: the client is not told.
    pub backchannel_logout_uri: Option<Url>,
    /// Where the end-session endpoint may send the browser back (FTR-009); default empty.
    pub post_logout_redirect_uris: Vec<Url>,
    /// Whether this client's authorisation requests must be pushed (RFC 9126 §6, FTR-009).
    pub require_pushed_authorization_requests: bool,
    /// Whether this public client may exchange a code without a DPoP proof and get an unbound
    /// access token (ADR-0047); the operator file's only, default false.
    pub dpop_exempt: bool,
}

impl Client {
    /// The validated RFC 7591 metadata, as stored and as echoed to a registering client: only
    /// the members [`validate`] knows, never a secret.
    pub fn metadata_json(&self) -> Value {
        let mut m = json!({
            "client_name": self.client_name,
            "token_endpoint_auth_method": self.auth_method.as_str(),
            "redirect_uris": self.redirect_uris.iter().map(Url::as_str).collect::<Vec<_>>(),
            "grant_types": self.grant_types.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
            "response_types": ["code"],
            "id_token_signed_response_alg": self.id_token_alg.name(),
        });
        let obj = m.as_object_mut().expect("an object");
        if let Some(jwks) = &self.jwks {
            obj.insert(
                "jwks".into(),
                serde_json::to_value(jwks).expect("a JWK set serialises"),
            );
        }
        if let Some(dn) = &self.tls_client_auth_subject_dn {
            obj.insert("tls_client_auth_subject_dn".into(), dn.clone().into());
        }
        if let Some(uri) = &self.backchannel_logout_uri {
            obj.insert("backchannel_logout_uri".into(), uri.as_str().into());
        }
        if !self.post_logout_redirect_uris.is_empty() {
            obj.insert(
                "post_logout_redirect_uris".into(),
                self.post_logout_redirect_uris
                    .iter()
                    .map(Url::as_str)
                    .collect::<Vec<_>>()
                    .into(),
            );
        }
        if self.require_pushed_authorization_requests {
            obj.insert("require_pushed_authorization_requests".into(), true.into());
        }
        m
    }
}

/// The client metadata as given (RFC 7591 §2, and the operator file's `client_id`,
/// `client_type` and `allowed_resources`). Members are kept loosely typed, so [`validate`] can
/// name the member it refuses; unknown members are dropped on reading.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, utoipa::ToSchema)]
pub struct ClientMetadata {
    /// The id; the operator file's only (DCR assigns one).
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub client_type: Option<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    pub redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub jwks: Option<Value>,
    #[serde(default)]
    pub tls_client_auth_subject_dn: Option<String>,
    #[serde(default)]
    pub id_token_signed_response_alg: Option<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    #[serde(default)]
    pub response_types: Option<Vec<String>>,
    /// The access-token audiences; the operator file's only.
    #[serde(default)]
    pub allowed_resources: Option<Vec<String>>,
    /// The back-channel logout URI (OpenID Connect Back-Channel Logout 1.0 §2.2): `https`, no
    /// fragment, used exactly.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// Where the end-session endpoint may return the browser (RP-Initiated Logout §3.1): `https`,
    /// or `http` on `127.0.0.1` for a confidential client; no fragment; matched exactly.
    #[serde(default)]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// Whether the client's authorisation requests must be pushed (RFC 9126 §6); default false.
    #[serde(default)]
    pub require_pushed_authorization_requests: Option<bool>,
    /// Whether a public client may exchange a code without a DPoP proof (ADR-0047); the
    /// operator file's only, refused on a confidential client or beside `refresh_token`.
    #[serde(default)]
    pub dpop_exempt: Option<bool>,
}

/// The RFC 7591 error code of a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataErrorCode {
    /// `invalid_redirect_uri`.
    InvalidRedirectUri,
    /// `invalid_client_metadata`.
    InvalidClientMetadata,
}

/// Why client metadata was refused: the RFC 7591 code, the member, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataError {
    /// The error code.
    pub code: MetadataErrorCode,
    /// The member refused.
    pub field: &'static str,
    /// Why, for `error_description`.
    pub why: String,
}

impl MetadataError {
    fn meta(field: &'static str, why: impl Into<String>) -> Self {
        Self {
            code: MetadataErrorCode::InvalidClientMetadata,
            field,
            why: why.into(),
        }
    }

    fn redirect(why: impl Into<String>) -> Self {
        Self {
            code: MetadataErrorCode::InvalidRedirectUri,
            field: "redirect_uris",
            why: why.into(),
        }
    }

    /// `invalid_redirect_uri` or `invalid_client_metadata`.
    pub fn error_code(&self) -> &'static str {
        match self.code {
            MetadataErrorCode::InvalidRedirectUri => "invalid_redirect_uri",
            MetadataErrorCode::InvalidClientMetadata => "invalid_client_metadata",
        }
    }
}

impl fmt::Display for MetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.why)
    }
}

impl std::error::Error for MetadataError {}

/// Validates `meta` from `source` into a [`Client`]. A DCR client's id is set by the caller.
/// Private logout targets are refused; see [`validate_with`].
pub fn validate(meta: ClientMetadata, source: ClientSource) -> Result<Client, MetadataError> {
    validate_with(meta, source, false)
}

/// [`validate`], with `allow_private_targets` (`SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS`) deciding
/// whether `backchannel_logout_uri` may name an internal address or loopback `http`.
pub fn validate_with(
    meta: ClientMetadata,
    source: ClientSource,
    allow_private_targets: bool,
) -> Result<Client, MetadataError> {
    // client_id: the operator writes it; DCR assigns one later.
    let client_id = match source {
        ClientSource::Operator => match meta.client_id.as_deref().map(str::trim) {
            Some(id) if !id.is_empty() => ClientId(id.to_owned()),
            _ => return Err(MetadataError::meta("client_id", "is required")),
        },
        ClientSource::Dcr => ClientId(String::new()),
    };

    // client_name.
    let client_name = match meta.client_name.as_deref().map(str::trim) {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ => return Err(MetadataError::meta("client_name", "is required")),
    };
    if client_name.chars().count() > MAX_CLIENT_NAME {
        return Err(MetadataError::meta(
            "client_name",
            format!("is longer than {MAX_CLIENT_NAME} characters"),
        ));
    }
    if let Err(reason) = sigillr_model::names::screen_text(&client_name) {
        return Err(MetadataError::meta(
            "client_name",
            format!("is refused ({})", reason.code()),
        ));
    }

    // The authentication method decides the client type.
    let method = meta
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic");
    let auth_method = match method {
        "none" => AuthMethod::None,
        "private_key_jwt" => AuthMethod::PrivateKeyJwt,
        "tls_client_auth" => AuthMethod::TlsClientAuth,
        "self_signed_tls_client_auth" => AuthMethod::SelfSignedTlsClientAuth,
        "client_secret_basic" | "client_secret_post" | "client_secret_jwt" => {
            return Err(MetadataError::meta(
                "token_endpoint_auth_method",
                format!("{method} is not offered: shared client secrets are not supported"),
            ));
        }
        other => {
            return Err(MetadataError::meta(
                "token_endpoint_auth_method",
                format!("{other} is not supported"),
            ));
        }
    };
    let client_type = if auth_method == AuthMethod::None {
        ClientType::Public
    } else {
        ClientType::Confidential
    };
    if let Some(t) = meta.client_type.as_deref()
        && t != client_type.as_str()
    {
        return Err(MetadataError::meta(
            "client_type",
            format!(
                "{t} contradicts token_endpoint_auth_method {method}, which makes a {} client",
                client_type.as_str()
            ),
        ));
    }

    // jwks.
    let jwks = match meta.jwks {
        None | Some(Value::Null) => None,
        Some(v) => Some(client_jwks(v)?),
    };
    if matches!(
        auth_method,
        AuthMethod::PrivateKeyJwt | AuthMethod::SelfSignedTlsClientAuth
    ) && jwks.is_none()
    {
        return Err(MetadataError::meta(
            "jwks",
            format!("is required for {method}"),
        ));
    }
    let tls_client_auth_subject_dn = meta
        .tls_client_auth_subject_dn
        .map(|d| d.trim().to_owned())
        .filter(|d| !d.is_empty());
    if auth_method == AuthMethod::TlsClientAuth && tls_client_auth_subject_dn.is_none() {
        return Err(MetadataError::meta(
            "tls_client_auth_subject_dn",
            "is required for tls_client_auth",
        ));
    }

    // redirect_uris.
    let redirect_uris = match meta.redirect_uris {
        Some(r) if !r.is_empty() => r
            .iter()
            .map(|u| redirect_uri(u))
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(MetadataError::redirect("at least one is required")),
    };

    // grant_types and response_types.
    let grant_types = match meta.grant_types {
        None => vec![GrantType::AuthorizationCode],
        Some(g) if g.is_empty() => {
            return Err(MetadataError::meta("grant_types", "must not be empty"));
        }
        Some(g) => {
            let mut out = Vec::new();
            for name in &g {
                let t = match name.as_str() {
                    "authorization_code" => GrantType::AuthorizationCode,
                    "refresh_token" => GrantType::RefreshToken,
                    other => {
                        return Err(MetadataError::meta(
                            "grant_types",
                            format!("{other} is not offered"),
                        ));
                    }
                };
                if !out.contains(&t) {
                    out.push(t);
                }
            }
            out
        }
    };
    if let Some(r) = &meta.response_types
        && r.as_slice() != ["code"]
    {
        return Err(MetadataError::meta("response_types", "must be [\"code\"]"));
    }

    // id_token_signed_response_alg.
    let id_token_alg = match meta.id_token_signed_response_alg.as_deref() {
        None | Some("ES256") => Alg::ES256,
        Some("RS256") => Alg::RS256,
        Some(other) => {
            return Err(MetadataError::meta(
                "id_token_signed_response_alg",
                format!("{other} is not offered: ES256 or RS256"),
            ));
        }
    };

    // allowed_resources: the operator's only.
    let allowed_resources = match (source, meta.allowed_resources) {
        (ClientSource::Operator, Some(r)) => r
            .iter()
            .map(|u| {
                Url::parse(u).map_err(|e| {
                    MetadataError::meta("allowed_resources", format!("{u} is not a URL: {e}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => Vec::new(),
    };

    let backchannel_logout_uri = match meta.backchannel_logout_uri.as_deref() {
        None => None,
        Some(text) => Some(logout_uri(text, allow_private_targets)?),
    };

    let post_logout_redirect_uris = meta
        .post_logout_redirect_uris
        .unwrap_or_default()
        .iter()
        .map(|u| post_logout_uri(u, client_type))
        .collect::<Result<Vec<_>, _>>()?;
    let require_pushed_authorization_requests =
        meta.require_pushed_authorization_requests.unwrap_or(false);

    // dpop_exempt: the operator's only (ADR-0047), on a public client without refresh_token.
    let dpop_exempt = source == ClientSource::Operator && meta.dpop_exempt == Some(true);
    if dpop_exempt
        && (client_type == ClientType::Confidential || auth_method != AuthMethod::None)
    {
        return Err(MetadataError::meta(
            "dpop_exempt",
            format!("{client_id}: is allowed only on a public client"),
        ));
    }
    if dpop_exempt && grant_types.contains(&GrantType::RefreshToken) {
        return Err(MetadataError::meta(
            "dpop_exempt",
            format!("{client_id}: is not allowed beside the refresh_token grant"),
        ));
    }

    Ok(Client {
        client_id,
        client_name,
        client_type,
        auth_method,
        redirect_uris,
        jwks,
        tls_client_auth_subject_dn,
        id_token_alg,
        grant_types,
        allowed_resources,
        source,
        backchannel_logout_uri,
        post_logout_redirect_uris,
        require_pushed_authorization_requests,
        dpop_exempt,
    })
}

/// One post-logout redirect URI, checked: absolute, no fragment, no wildcard, `https`, or `http`
/// on `127.0.0.1` only for a confidential client (RP-Initiated Logout §3.1).
fn post_logout_uri(text: &str, client_type: ClientType) -> Result<Url, MetadataError> {
    const FIELD: &str = "post_logout_redirect_uris";
    if text.contains('*') {
        return Err(MetadataError::meta(
            FIELD,
            format!("{text}: wildcards are not allowed"),
        ));
    }
    let url = Url::parse(text)
        .map_err(|e| MetadataError::meta(FIELD, format!("{text} is not an absolute URL: {e}")))?;
    if url.fragment().is_some() {
        return Err(MetadataError::meta(
            FIELD,
            format!("{text}: a fragment is not allowed"),
        ));
    }
    match url.scheme() {
        "https" if url.host().is_some() => Ok(url),
        "http" if is_loopback(&url) && client_type == ClientType::Confidential => Ok(url),
        "http" if is_loopback(&url) => Err(MetadataError::meta(
            FIELD,
            format!("{text}: http on 127.0.0.1 is allowed only for a confidential client"),
        )),
        _ => Err(MetadataError::meta(
            FIELD,
            format!("{text}: must be https (or http on 127.0.0.1 for a confidential client)"),
        )),
    }
}

/// Whether a presented `post_logout_redirect_uri` is one the client registered: exact string
/// equality, with no loopback-port relaxation (RP-Initiated Logout §3).
pub fn post_logout_matches(client: &Client, presented: &str) -> bool {
    client
        .post_logout_redirect_uris
        .iter()
        .any(|u| u.as_str() == presented)
}

/// The back-channel logout URI, checked: absolute, no fragment, no wildcard, and the
/// destination rule of [`crate::ssrf::check_uri`].
fn logout_uri(text: &str, allow_private_targets: bool) -> Result<Url, MetadataError> {
    const FIELD: &str = "backchannel_logout_uri";
    if text.contains('*') {
        return Err(MetadataError::meta(
            FIELD,
            format!("{text}: wildcards are not allowed"),
        ));
    }
    let url = Url::parse(text)
        .map_err(|e| MetadataError::meta(FIELD, format!("{text} is not an absolute URL: {e}")))?;
    if url.fragment().is_some() {
        return Err(MetadataError::meta(
            FIELD,
            format!("{text}: a fragment is not allowed"),
        ));
    }
    crate::ssrf::check_uri(&url, allow_private_targets)
        .map_err(|e| MetadataError::meta(FIELD, format!("{text} {e}")))?;
    Ok(url)
}

/// A client's JWK set: EC P-256 or RSA keys of at least 2048 bits, at least one.
fn client_jwks(v: Value) -> Result<JwkSet, MetadataError> {
    let set: JwkSet = serde_json::from_value(v).map_err(|e| {
        MetadataError::meta("jwks", format!("is not a JWK set of EC or RSA keys: {e}"))
    })?;
    if set.keys.is_empty() {
        return Err(MetadataError::meta("jwks", "holds no key"));
    }
    for (i, k) in set.keys.iter().enumerate() {
        let key = k
            .to_public_key()
            .map_err(|e| MetadataError::meta("jwks", format!("key {i}: {e}")))?;
        if let Some(bits) = key.rsa_bits()
            && bits < 2048
        {
            return Err(MetadataError::meta(
                "jwks",
                format!("key {i}: an RSA key of {bits} bits; at least 2048 are needed"),
            ));
        }
    }
    Ok(set)
}

/// One redirect URI, checked.
fn redirect_uri(text: &str) -> Result<Url, MetadataError> {
    if text.contains('*') {
        return Err(MetadataError::redirect(format!(
            "{text}: wildcards are not allowed"
        )));
    }
    let url = Url::parse(text)
        .map_err(|e| MetadataError::redirect(format!("{text} is not an absolute URL: {e}")))?;
    if url.fragment().is_some() {
        return Err(MetadataError::redirect(format!(
            "{text}: a fragment is not allowed"
        )));
    }
    match url.scheme() {
        "https" if url.host().is_some() => Ok(url),
        "http" if is_loopback(&url) => Ok(url),
        "http" => Err(MetadataError::redirect(format!(
            "{text}: http is allowed only on 127.0.0.1"
        ))),
        _ => Err(MetadataError::redirect(format!(
            "{text}: must be https (or http on 127.0.0.1)"
        ))),
    }
}

/// `http://127.0.0.1`, any port (RFC 8252 §7.3; ADR-0003 allows only this loopback form).
fn is_loopback(url: &Url) -> bool {
    url.scheme() == "http" && url.host_str() == Some("127.0.0.1")
}

/// Whether a presented redirect URI matches a registered one: exact string equality, except
/// for a loopback redirect (`http://127.0.0.1`), whose port is ignored (RFC 8252 §7.3).
pub fn redirect_matches(registered: &Url, presented: &str) -> bool {
    if registered.as_str() == presented {
        return true;
    }
    if !is_loopback(registered) {
        return false;
    }
    let Ok(p) = Url::parse(presented) else {
        return false;
    };
    if !is_loopback(&p) {
        return false;
    }
    let (mut r, mut p) = (registered.clone(), p);
    if r.set_port(None).is_err() || p.set_port(None).is_err() {
        return false;
    }
    r == p
}

/// Why the clients file was refused; the service does not start.
#[derive(Debug)]
pub enum ClientFileError {
    /// The file could not be read.
    Read(std::io::Error),
    /// The file is not YAML with a `clients` list.
    Syntax(String),
    /// Entry `index` (from 0) was refused.
    Entry {
        /// The entry's position in `clients`, from 0.
        index: usize,
        /// The member refused.
        field: &'static str,
        /// Why.
        why: String,
    },
}

impl fmt::Display for ClientFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientFileError::Read(e) => write!(f, "cannot read the clients file: {e}"),
            ClientFileError::Syntax(e) => write!(f, "the clients file is not valid: {e}"),
            ClientFileError::Entry { index, field, why } => {
                write!(f, "clients file entry {index}: {field} {why}")
            }
        }
    }
}

impl std::error::Error for ClientFileError {}

#[derive(Deserialize)]
struct ClientsFile {
    #[serde(default)]
    clients: Vec<Value>,
}

/// Why a registration failed.
#[derive(Debug, thiserror::Error)]
pub enum DcrError {
    /// The metadata was refused (`400`).
    #[error("{0}")]
    Metadata(MetadataError),
    /// The private store could not be written (`503`).
    #[error("the private store: {0}")]
    Store(#[from] PrivateError),
    /// The registry has no private store (`503`).
    #[error("client registration is not available")]
    Unavailable,
}

/// The clients: operator clients (an immutable map) and the private store's DCR clients.
pub struct ClientRegistry {
    operator: HashMap<ClientId, Client>,
    store: Option<(PrivateStore, Arc<dyn Clock>)>,
    allow_private_targets: bool,
}

impl fmt::Debug for ClientRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientRegistry")
            .field("operator", &self.operator.len())
            .field("dcr", &self.store.is_some())
            .finish()
    }
}

impl ClientRegistry {
    /// A registry with no operator clients.
    pub fn empty() -> Self {
        Self::empty_with(false)
    }

    /// [`ClientRegistry::empty`], with `allow_private_targets` applied at DCR registration.
    pub fn empty_with(allow_private_targets: bool) -> Self {
        Self {
            operator: HashMap::new(),
            store: None,
            allow_private_targets,
        }
    }

    /// The operator clients of the YAML file at `path` (`clients: [...]`), each validated;
    /// refuses the whole file on any invalid entry, naming its index and member. Duplicate ids
    /// are refused.
    pub fn from_file(path: &Path) -> Result<Self, ClientFileError> {
        Self::from_file_with(path, false)
    }

    /// [`ClientRegistry::from_file`], with `allow_private_targets` applied to every client's
    /// `backchannel_logout_uri`, here and at DCR registration (see [`validate_with`]).
    pub fn from_file_with(
        path: &Path,
        allow_private_targets: bool,
    ) -> Result<Self, ClientFileError> {
        let bytes = std::fs::read(path).map_err(ClientFileError::Read)?;
        Self::from_yaml_with(&bytes, allow_private_targets)
    }

    /// [`ClientRegistry::from_file`] over the file's bytes.
    pub fn from_yaml(bytes: &[u8]) -> Result<Self, ClientFileError> {
        Self::from_yaml_with(bytes, false)
    }

    /// [`ClientRegistry::from_file_with`] over the file's bytes.
    pub fn from_yaml_with(
        bytes: &[u8],
        allow_private_targets: bool,
    ) -> Result<Self, ClientFileError> {
        let file: ClientsFile =
            serde_saphyr::from_slice(bytes).map_err(|e| ClientFileError::Syntax(e.to_string()))?;
        let mut operator = HashMap::new();
        for (index, entry) in file.clients.into_iter().enumerate() {
            let meta: ClientMetadata =
                serde_json::from_value(entry).map_err(|e| ClientFileError::Entry {
                    index,
                    field: "entry",
                    why: format!("is not client metadata: {e}"),
                })?;
            let client = validate_with(meta, ClientSource::Operator, allow_private_targets)
                .map_err(|e| ClientFileError::Entry {
                    index,
                    field: e.field,
                    why: e.why,
                })?;
            if operator.contains_key(&client.client_id) {
                return Err(ClientFileError::Entry {
                    index,
                    field: "client_id",
                    why: format!("{} is already used by an earlier entry", client.client_id),
                });
            }
            operator.insert(client.client_id.clone(), client);
        }
        Ok(Self {
            operator,
            store: None,
            allow_private_targets,
        })
    }

    /// This registry with DCR clients in `store`, registered at `clock`'s time.
    pub fn with_store(mut self, store: PrivateStore, clock: Arc<dyn Clock>) -> Self {
        self.store = Some((store, clock));
        self
    }

    /// The operator clients, in no order.
    pub fn operator_clients(&self) -> impl Iterator<Item = &Client> {
        self.operator.values()
    }

    /// The client `id`: an operator client first, then a DCR client that is not disabled.
    pub async fn get(&self, id: &ClientId) -> Result<Option<Client>, PrivateError> {
        if let Some(c) = self.operator.get(id) {
            return Ok(Some(c.clone()));
        }
        let Some((store, _)) = &self.store else {
            return Ok(None);
        };
        let Some(row) = store.oidc_clients().get(id.as_str()).await? else {
            return Ok(None);
        };
        if row.disabled_at.is_some() {
            return Ok(None);
        }
        let meta: ClientMetadata = serde_json::from_value(row.metadata)
            .map_err(|e| PrivateError::Corrupt(format!("client {}: {e}", row.client_id)))?;
        let mut client = validate_with(meta, ClientSource::Dcr, self.allow_private_targets)
            .map_err(|e| PrivateError::Corrupt(format!("client {}: {e}", row.client_id)))?;
        client.client_id = ClientId(row.client_id);
        Ok(Some(client))
    }

    /// Registers a DCR client: validates `meta`, assigns `dcr_` and 16 random bytes in base32,
    /// and stores it with the initial token's id. Returns the client and when it was registered.
    pub async fn register(
        &self,
        meta: ClientMetadata,
        initial_token: &InitialToken,
    ) -> Result<(Client, time::OffsetDateTime), DcrError> {
        let mut client = validate_with(meta, ClientSource::Dcr, self.allow_private_targets)
            .map_err(DcrError::Metadata)?;
        let Some((store, clock)) = &self.store else {
            return Err(DcrError::Unavailable);
        };
        let id = format!(
            "dcr_{}",
            data_encoding::BASE32_NOPAD.encode(&sigillr_pki::crypto::random_bytes::<16>())
        );
        client.client_id = ClientId(id);
        let now = clock.now();
        store
            .oidc_clients()
            .insert(&OidcClientRow {
                client_id: client.client_id.0.clone(),
                client_type: client.client_type.as_str().to_owned(),
                metadata: client.metadata_json(),
                initial_token_id: initial_token.id().to_owned(),
                registered_at: now,
                disabled_at: None,
            })
            .await?;
        tracing::info!(
            client_id = %client.client_id,
            client_type = client.client_type.as_str(),
            initial_token_id = initial_token.id(),
            "oidc.client_registered"
        );
        Ok((client, now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(method: &str, redirect: &str) -> ClientMetadata {
        ClientMetadata {
            client_name: Some("Example".into()),
            token_endpoint_auth_method: Some(method.into()),
            redirect_uris: Some(vec![redirect.into()]),
            ..ClientMetadata::default()
        }
    }

    #[test]
    fn validate_refuses_secrets_wildcards_and_non_loopback_http() {
        let ok = validate(meta("none", "https://app.example/cb"), ClientSource::Dcr).unwrap();
        assert_eq!(ok.client_type, ClientType::Public);
        for m in [
            "client_secret_basic",
            "client_secret_post",
            "client_secret_jwt",
        ] {
            let e = validate(meta(m, "https://app.example/cb"), ClientSource::Dcr).unwrap_err();
            assert_eq!(e.error_code(), "invalid_client_metadata");
        }
        let absent = ClientMetadata {
            token_endpoint_auth_method: None,
            ..meta("none", "https://app.example/cb")
        };
        assert!(validate(absent, ClientSource::Dcr).is_err());
        for r in [
            "https://*.example/cb",
            "http://app.example/cb",
            "http://localhost:8080/cb",
            "http://[::1]:8080/cb",
            "https://app.example/cb#x",
            "/cb",
        ] {
            let e = validate(meta("none", r), ClientSource::Dcr).unwrap_err();
            assert_eq!(e.error_code(), "invalid_redirect_uri", "{r}");
        }
        assert!(validate(meta("none", "http://127.0.0.1:4000/cb"), ClientSource::Dcr).is_ok());
        let contradicts = ClientMetadata {
            client_type: Some("confidential".into()),
            ..meta("none", "https://app.example/cb")
        };
        assert_eq!(
            validate(contradicts, ClientSource::Dcr).unwrap_err().field,
            "client_type"
        );
        let email_name = ClientMetadata {
            client_name: Some("mail me at someone@example.com".into()),
            ..meta("none", "https://app.example/cb")
        };
        assert_eq!(
            validate(email_name, ClientSource::Dcr).unwrap_err().field,
            "client_name"
        );
        let no_jwks = meta("private_key_jwt", "https://app.example/cb");
        assert_eq!(
            validate(no_jwks, ClientSource::Dcr).unwrap_err().field,
            "jwks"
        );
    }

    #[test]
    fn redirect_matches_exactly_or_loopback_any_port() {
        let reg: Url = "https://app.example/cb".parse().unwrap();
        assert!(redirect_matches(&reg, "https://app.example/cb"));
        assert!(!redirect_matches(&reg, "https://app.example/cb/"));
        assert!(!redirect_matches(&reg, "https://app.example/cb?x=1"));
        let lo: Url = "http://127.0.0.1:4000/cb".parse().unwrap();
        assert!(redirect_matches(&lo, "http://127.0.0.1:51234/cb"));
        assert!(redirect_matches(&lo, "http://127.0.0.1/cb"));
        assert!(!redirect_matches(&lo, "http://127.0.0.1:51234/other"));
        assert!(!redirect_matches(&lo, "http://localhost:4000/cb"));
    }

    #[test]
    fn clients_file_names_the_entry_and_member() {
        let yaml = b"clients:\n  - client_id: a\n    client_name: A\n    token_endpoint_auth_method: none\n    redirect_uris: [https://a.example/cb]\n  - client_id: b\n    client_name: B\n    token_endpoint_auth_method: none\n    redirect_uris: [https://*.example/cb]\n";
        match ClientRegistry::from_yaml(yaml) {
            Err(ClientFileError::Entry { index, field, .. }) => {
                assert_eq!((index, field), (1, "redirect_uris"));
            }
            other => panic!("{other:?}"),
        }
    }

    /// R-1 support: a bad `backchannel_logout_uri` is refused at registration (DCR and the
    /// operator file), a good one is kept exactly and echoed; loopback `http` only when private
    /// targets are allowed.
    #[test]
    fn registration_rejects_bad_logout_uri() {
        let with = |uri: &str| ClientMetadata {
            backchannel_logout_uri: Some(uri.into()),
            ..meta("none", "https://rp.example/cb")
        };
        for bad in [
            "http://rp.example/logout",
            "https://rp.example/logout#frag",
            "https://*.example/logout",
            "/logout",
            "https://10.1.2.3/logout",
            "https://169.254.169.254/logout",
            "http://127.0.0.1:9000/logout",
            "ftp://rp.example/logout",
        ] {
            let e = validate(with(bad), ClientSource::Dcr).expect_err(bad);
            assert_eq!(
                (e.error_code(), e.field),
                ("invalid_client_metadata", "backchannel_logout_uri"),
                "{bad}"
            );
        }
        let ok = validate(with("https://rp.example/logout?x=1"), ClientSource::Dcr).unwrap();
        assert_eq!(
            ok.backchannel_logout_uri.as_ref().map(Url::as_str),
            Some("https://rp.example/logout?x=1")
        );
        assert_eq!(
            ok.metadata_json()["backchannel_logout_uri"],
            "https://rp.example/logout?x=1"
        );
        assert!(
            validate(meta("none", "https://rp.example/cb"), ClientSource::Dcr)
                .unwrap()
                .backchannel_logout_uri
                .is_none()
        );
        let local = validate_with(
            with("http://127.0.0.1:9000/logout"),
            ClientSource::Dcr,
            true,
        )
        .unwrap();
        assert_eq!(
            local.backchannel_logout_uri.map(String::from).as_deref(),
            Some("http://127.0.0.1:9000/logout")
        );
        let yaml = b"clients:\n  - client_id: a\n    client_name: A\n    token_endpoint_auth_method: none\n    redirect_uris: [https://a.example/cb]\n    backchannel_logout_uri: http://a.example/logout\n";
        match ClientRegistry::from_yaml(yaml) {
            Err(ClientFileError::Entry { index, field, .. }) => {
                assert_eq!((index, field), (0, "backchannel_logout_uri"));
            }
            other => panic!("expected an entry error, got {other:?}"),
        }
    }

    fn with_post_logout(method: &str, uris: &[&str]) -> ClientMetadata {
        let mut m = meta(method, "https://rp.example/cb");
        if method == "tls_client_auth" {
            m.tls_client_auth_subject_dn = Some("CN=rp".into());
        }
        m.post_logout_redirect_uris = Some(uris.iter().map(|u| (*u).to_owned()).collect());
        m
    }

    /// FTR-009 R-3 support: post-logout URIs are https, or loopback http only for a confidential
    /// client; a fragment, a wildcard or a relative URL is refused, naming the member.
    #[test]
    fn post_logout_redirect_uris_validated() {
        let ok = validate(
            with_post_logout("none", &["https://rp.example/bye"]),
            ClientSource::Dcr,
        )
        .unwrap();
        assert_eq!(
            ok.post_logout_redirect_uris
                .iter()
                .map(Url::as_str)
                .collect::<Vec<_>>(),
            ["https://rp.example/bye"]
        );
        assert_eq!(
            ok.metadata_json()["post_logout_redirect_uris"],
            json!(["https://rp.example/bye"])
        );
        for bad in [
            "http://127.0.0.1:8080/bye",
            "http://rp.example/bye",
            "https://rp.example/bye#x",
            "https://*.example/bye",
            "/bye",
            "ftp://rp.example/bye",
        ] {
            let e = validate(with_post_logout("none", &[bad]), ClientSource::Dcr).expect_err(bad);
            assert_eq!(
                (e.error_code(), e.field),
                ("invalid_client_metadata", "post_logout_redirect_uris"),
                "{bad}"
            );
        }
        let conf = validate(
            with_post_logout("tls_client_auth", &["http://127.0.0.1:8080/bye"]),
            ClientSource::Dcr,
        )
        .unwrap();
        assert_eq!(conf.post_logout_redirect_uris.len(), 1);
        let none = validate(meta("none", "https://rp.example/cb"), ClientSource::Dcr).unwrap();
        assert!(none.post_logout_redirect_uris.is_empty());
        assert!(
            none.metadata_json()
                .get("post_logout_redirect_uris")
                .is_none()
        );
    }

    /// FTR-009 R-3 support: post-logout matching is exact, with no loopback-port relaxation.
    #[test]
    fn post_logout_matches_is_exact() {
        let c = validate(
            with_post_logout(
                "tls_client_auth",
                &["https://rp.example/bye", "http://127.0.0.1:8080/bye"],
            ),
            ClientSource::Dcr,
        )
        .unwrap();
        assert!(post_logout_matches(&c, "https://rp.example/bye"));
        assert!(post_logout_matches(&c, "http://127.0.0.1:8080/bye"));
        assert!(!post_logout_matches(&c, "http://127.0.0.1:9090/bye"));
        assert!(!post_logout_matches(&c, "http://127.0.0.1/bye"));
        assert!(!post_logout_matches(&c, "https://rp.example/bye/"));
        assert!(!post_logout_matches(&c, "https://rp.example/bye?x=1"));
        assert!(!post_logout_matches(&c, "https://rp.example/cb"));
    }

    /// FTR-009 R-2 support: `require_pushed_authorization_requests` round-trips through the DCR
    /// echo and the clients file, and defaults to false.
    #[test]
    fn require_par_metadata_round_trips() {
        let mut m = meta("none", "https://rp.example/cb");
        m.require_pushed_authorization_requests = Some(true);
        let c = validate(m, ClientSource::Dcr).unwrap();
        assert!(c.require_pushed_authorization_requests);
        let echoed = c.metadata_json();
        assert_eq!(echoed["require_pushed_authorization_requests"], true);
        let again: ClientMetadata = serde_json::from_value(echoed).unwrap();
        assert!(
            validate(again, ClientSource::Dcr)
                .unwrap()
                .require_pushed_authorization_requests
        );
        let plain = validate(meta("none", "https://rp.example/cb"), ClientSource::Dcr).unwrap();
        assert!(!plain.require_pushed_authorization_requests);
        assert!(
            plain
                .metadata_json()
                .get("require_pushed_authorization_requests")
                .is_none()
        );
        let yaml = b"clients:\n  - client_id: a\n    client_name: A\n    token_endpoint_auth_method: none\n    redirect_uris: [https://a.example/cb]\n    require_pushed_authorization_requests: true\n";
        let reg = ClientRegistry::from_yaml(yaml).unwrap();
        assert!(
            reg.operator_clients()
                .next()
                .expect("client a")
                .require_pushed_authorization_requests
        );
    }

    fn exempt_yaml(extra: &str) -> String {
        format!(
            "clients:\n  - client_id: sigstore\n    client_name: Sigstore\n    redirect_uris: [http://127.0.0.1/auth/callback]\n    dpop_exempt: true\n{extra}"
        )
    }

    /// DEF-046 R-4: `dpop_exempt` is the operator file's only; a DCR request carrying it is
    /// registered without it, and it is never echoed. The operator file's public client keeps it.
    #[test]
    fn dcr_ignores_dpop_exempt() {
        let m = ClientMetadata {
            dpop_exempt: Some(true),
            ..meta("none", "http://127.0.0.1/auth/callback")
        };
        let c = validate(m.clone(), ClientSource::Dcr).expect("registered");
        assert!(!c.dpop_exempt);
        assert!(c.metadata_json().get("dpop_exempt").is_none());
        let op = validate(
            ClientMetadata {
                client_id: Some("sigstore".into()),
                ..m
            },
            ClientSource::Operator,
        )
        .expect("operator client");
        assert!(op.dpop_exempt);
        assert!(op.metadata_json().get("dpop_exempt").is_none());
        let reg = ClientRegistry::from_yaml(
            exempt_yaml("    token_endpoint_auth_method: none\n    client_type: public\n    grant_types: [authorization_code]\n").as_bytes(),
        )
        .expect("an exempt public client loads");
        assert!(reg.operator_clients().next().expect("sigstore").dpop_exempt);
    }

    /// DEF-046 R-6: `dpop_exempt` on a confidential client stops the file from loading, naming
    /// the client and the member.
    #[test]
    fn clients_file_refuses_dpop_exempt_on_confidential_client() {
        let yaml = exempt_yaml(
            "    client_type: confidential\n    token_endpoint_auth_method: tls_client_auth\n    tls_client_auth_subject_dn: CN=sigstore\n",
        );
        match ClientRegistry::from_yaml(yaml.as_bytes()) {
            Err(ClientFileError::Entry { index, field, why }) => {
                assert_eq!((index, field), (0, "dpop_exempt"));
                assert!(why.contains("sigstore"), "{why}");
            }
            other => panic!("expected an entry error, got {other:?}"),
        }
    }

    /// DEF-046 R-6: `dpop_exempt` beside the refresh_token grant stops the file from loading,
    /// naming the client and the member.
    #[test]
    fn clients_file_refuses_dpop_exempt_with_refresh_grant() {
        let yaml = exempt_yaml(
            "    client_type: public\n    token_endpoint_auth_method: none\n    grant_types: [authorization_code, refresh_token]\n",
        );
        match ClientRegistry::from_yaml(yaml.as_bytes()) {
            Err(ClientFileError::Entry { index, field, why }) => {
                assert_eq!((index, field), (0, "dpop_exempt"));
                assert!(why.contains("sigstore"), "{why}");
            }
            other => panic!("expected an entry error, got {other:?}"),
        }
    }

}

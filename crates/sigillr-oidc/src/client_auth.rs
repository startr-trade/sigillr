//! Client authentication at the token endpoint and the binding it gives the access token
//! (RFC 8705, RFC 7523, RFC 9449).
//!
//! | Method | Proof | Binding |
//! |---|---|---|
//! | `none` (public) | `client_id` names a public client | a valid DPoP proof: `cnf.jkt` |
//! | `none`, `dpop_exempt` (ADR-0047) | as above, no `DPoP` header | none: no `cnf`, refused by every resource server |
//! | `self_signed_tls_client_auth` | the TLS certificate's key is in the client's `jwks` | `cnf.x5t#S256` |
//! | `tls_client_auth` | the TLS certificate chains to an accepted issuer, subject DN as registered | `cnf.x5t#S256` |
//! | `private_key_jwt` | a single-use `client_assertion` signed with a key in `jwks`, plus a TLS certificate | `cnf.x5t#S256` |
//!
//! A confidential client must therefore call the certificate host's alias; on the public host it
//! gets `invalid_request`. So confidential clients are bound by mTLS and public ones by DPoP
//! (R-3) by construction.
//!
//! The pushed authorisation request endpoint (RFC 9126 §2, FTR-009) authenticates clients by the
//! same rules, through [`authenticate_par`]: a confidential client only on the certificate host's
//! alias, and a public client with a DPoP proof that is optional there (RFC 9449 §10.1).
//!
//! The Design names `ClientAuth` an extractor over the request parts; the client's id and
//! assertion travel in the form body, which parts cannot read, so [`authenticate`] takes the
//! parsed form with the connection and headers.

use std::collections::HashMap;

use http::{HeaderMap, Method};
use sigillr_pki::{PresentedChain, PublicKey, parse_client_cert, subject_dn};
use sigillr_private::ReplayKind;
use sigillr_web::{ConnInfo, HostRole};
use time::OffsetDateTime;
use url::Url;

use crate::clients::{AuthMethod, Client, ClientId, ClientType};
use crate::dpop::{DpopError, DpopProof, single_header, verify_proof};
use crate::jws::{Alg, peek_header, verify_compact, verify_with_jwk};
use crate::{JwsError, Provider};

/// The RFC 7523 assertion type.
pub const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// What an access token is bound to (its `cnf`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Binding {
    /// The client's TLS certificate: `cnf.x5t#S256`, SHA-256 of its DER.
    Certificate {
        /// SHA-256 of the certificate's DER.
        x5t_s256: [u8; 32],
    },
    /// A DPoP key: `cnf.jkt`, its RFC 7638 thumbprint.
    Dpop {
        /// The key's thumbprint, base64url.
        jkt: String,
    },
    /// No `cnf`: the access token is unbound, so every resource server refuses it (a
    /// `dpop_exempt` public client that sent no proof, ADR-0047).
    None,
}

/// An authenticated client and the binding of the tokens it gets.
#[derive(Debug, Clone)]
pub struct ClientAuth {
    /// The client.
    pub client: Client,
    /// What its access tokens are bound to.
    pub binding: Binding,
    /// The DPoP proof that came with the request (a public client's; also checked against a
    /// code's `dpop_jkt`).
    pub dpop: Option<DpopProof>,
}

/// Why a client was not authenticated.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientAuthError {
    /// `401 invalid_client`.
    #[error("invalid_client: {0}")]
    InvalidClient(&'static str),
    /// `400 invalid_dpop_proof`.
    #[error("invalid_dpop_proof: {0}")]
    InvalidDpop(DpopError),
    /// `400 invalid_request`.
    #[error("invalid_request: {0}")]
    InvalidRequest(&'static str),
    /// `503`: the client registry or the replay store cannot be reached.
    #[error("temporarily unavailable")]
    Unavailable,
}

impl ClientAuthError {
    /// The OAuth error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidClient(_) => "invalid_client",
            Self::InvalidDpop(_) => "invalid_dpop_proof",
            Self::InvalidRequest(_) => "invalid_request",
            Self::Unavailable => "temporarily_unavailable",
        }
    }

    /// A description safe to send (it names no secret).
    pub fn description(&self) -> String {
        match self {
            Self::InvalidClient(d) | Self::InvalidRequest(d) => (*d).to_owned(),
            Self::InvalidDpop(e) => e.to_string(),
            Self::Unavailable => "try again later".to_owned(),
        }
    }
}

/// The request as client authentication sees it.
#[derive(Debug, Clone, Copy)]
pub struct ClientRequest<'a> {
    /// The connection: which host, and the TLS client certificate if one was sent.
    pub conn: Option<&'a ConnInfo>,
    /// The request's headers (`DPoP`).
    pub headers: &'a HeaderMap,
    /// The request's method.
    pub method: &'a Method,
    /// The configured URL of the endpoint called (the DPoP `htu`).
    pub endpoint: &'a Url,
    /// The form parameters.
    pub form: &'a HashMap<String, String>,
}

/// Authenticates the client of a token-endpoint request and works out the binding.
pub async fn authenticate(
    p: &Provider,
    req: ClientRequest<'_>,
) -> Result<ClientAuth, ClientAuthError> {
    let assertion = req.form.get("client_assertion").map(String::as_str);
    let client = lookup(p, req.form, assertion).await?;
    let now = p.account.clock.now();

    if client.client_type == ClientType::Public || client.auth_method == AuthMethod::None {
        if assertion.is_some() {
            return Err(ClientAuthError::InvalidClient(
                "a public client sends no assertion",
            ));
        }
        let Some(header) = single_header(req.headers).map_err(ClientAuthError::InvalidDpop)? else {
            let binding = without_proof(&client)?;
            return Ok(ClientAuth {
                client,
                binding,
                dpop: None,
            });
        };
        let proof = verify_proof(p, Some(header), req.method, req.endpoint, None)
            .await
            .map_err(|e| match e {
                DpopError::Unavailable => ClientAuthError::Unavailable,
                other => ClientAuthError::InvalidDpop(other),
            })?;
        return Ok(ClientAuth {
            client,
            binding: Binding::Dpop {
                jkt: proof.jkt.clone(),
            },
            dpop: Some(proof),
        });
    }

    let x5t_s256 = confidential(p, &client, req, now).await?;
    Ok(ClientAuth {
        client,
        binding: Binding::Certificate { x5t_s256 },
        dpop: None,
    })
}

/// The binding of a public client that sent no DPoP proof: none for a `dpop_exempt` client
/// (ADR-0047), otherwise `invalid_dpop_proof`.
fn without_proof(client: &Client) -> Result<Binding, ClientAuthError> {
    if client.dpop_exempt {
        Ok(Binding::None)
    } else {
        Err(ClientAuthError::InvalidDpop(DpopError::Missing))
    }
}

/// A pushed authorisation request's client (RFC 9126 §2) and the DPoP proof it sent, if any.
#[derive(Debug, Clone)]
pub struct ParClient {
    /// The client.
    pub client: Client,
    /// A public client's DPoP proof, when one was sent (never for a confidential client).
    pub dpop: Option<DpopProof>,
}

/// A PAR request's client: a public client with an optional DPoP proof (verified when sent,
/// `htu` = the PAR URL of the host called), or a confidential client authenticated exactly as at
/// the token endpoint (certificate host only).
pub async fn authenticate_par(
    p: &Provider,
    req: ClientRequest<'_>,
) -> Result<ParClient, ClientAuthError> {
    let assertion = req.form.get("client_assertion").map(String::as_str);
    let client = lookup(p, req.form, assertion).await?;
    let now = p.account.clock.now();
    if client.client_type == ClientType::Public || client.auth_method == AuthMethod::None {
        if assertion.is_some() {
            return Err(ClientAuthError::InvalidClient(
                "a public client sends no assertion",
            ));
        }
        let dpop = match single_header(req.headers).map_err(ClientAuthError::InvalidDpop)? {
            None => None,
            Some(h) => Some(
                verify_proof(p, Some(h), req.method, req.endpoint, None)
                    .await
                    .map_err(|e| match e {
                        DpopError::Unavailable => ClientAuthError::Unavailable,
                        other => ClientAuthError::InvalidDpop(other),
                    })?,
            ),
        };
        return Ok(ParClient { client, dpop });
    }
    confidential(p, &client, req, now).await?;
    if req.headers.contains_key(crate::dpop::DPOP_HEADER) {
        return Err(ClientAuthError::InvalidRequest(
            "a confidential client's tokens are bound to its certificate",
        ));
    }
    Ok(ParClient { client, dpop: None })
}

/// The request's client: by `client_id`, or the assertion's unverified `iss`.
async fn lookup(
    p: &Provider,
    form: &HashMap<String, String>,
    assertion: Option<&str>,
) -> Result<Client, ClientAuthError> {
    let client_id = match (form.get("client_id"), assertion) {
        (Some(id), _) => id.clone(),
        (None, Some(a)) => assertion_issuer(a).ok_or(ClientAuthError::InvalidClient(
            "the client assertion names no client",
        ))?,
        (None, None) => return Err(ClientAuthError::InvalidClient("no client_id")),
    };
    match p.clients.get(&ClientId(client_id)).await {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(ClientAuthError::InvalidClient("unknown client")),
        Err(e) => {
            tracing::warn!(error = %e, "client registry unavailable");
            Err(ClientAuthError::Unavailable)
        }
    }
}

/// A confidential client's authentication, shared by the token and PAR endpoints: only on the
/// certificate host, by its registered method. Returns the SHA-256 of the TLS certificate (the
/// tokens' `cnf.x5t#S256`).
async fn confidential(
    p: &Provider,
    client: &Client,
    req: ClientRequest<'_>,
    now: OffsetDateTime,
) -> Result<[u8; 32], ClientAuthError> {
    let assertion = req.form.get("client_assertion").map(String::as_str);
    let role = req.conn.map(|c| c.role);
    let chain = req.conn.and_then(|c| c.chain.as_deref());
    if role != Some(HostRole::Certificate) {
        return Err(ClientAuthError::InvalidRequest(
            "confidential clients use the mTLS endpoint",
        ));
    }
    let chain = chain.ok_or(ClientAuthError::InvalidClient("no TLS client certificate"))?;
    let cert = parse_client_cert(chain)
        .map_err(|_| ClientAuthError::InvalidClient("the TLS client certificate is unusable"))?;
    match client.auth_method {
        AuthMethod::SelfSignedTlsClientAuth => {
            let key = PublicKey::from_spki_der(&cert.spki_der).map_err(|_| {
                ClientAuthError::InvalidClient("the TLS client certificate's key is unsupported")
            })?;
            let registered = client.jwks.as_ref().is_some_and(|set| {
                set.keys
                    .iter()
                    .any(|k| k.to_public_key().ok() == Some(key.clone()))
            });
            if !registered {
                return Err(ClientAuthError::InvalidClient(
                    "the TLS client certificate's key is not registered",
                ));
            }
        }
        AuthMethod::TlsClientAuth => {
            check_tls_client_auth(p, client, chain, now)?;
        }
        AuthMethod::PrivateKeyJwt => {
            let a = assertion.ok_or(ClientAuthError::InvalidClient("no client assertion"))?;
            if req.form.get("client_assertion_type").map(String::as_str) != Some(JWT_BEARER) {
                return Err(ClientAuthError::InvalidClient(
                    "unsupported client_assertion_type",
                ));
            }
            check_assertion(p, client, a, now).await?;
        }
        AuthMethod::None => unreachable!("handled above"),
    }
    Ok(cert.cert_sha256)
}

/// RFC 8705 §2.1: the chain leads to an accepted issuer and the subject DN is the registered one.
fn check_tls_client_auth(
    p: &Provider,
    client: &Client,
    chain: &PresentedChain,
    now: OffsetDateTime,
) -> Result<(), ClientAuthError> {
    p.client_trust.verify(chain, now).map_err(|_| {
        ClientAuthError::InvalidClient("the TLS client certificate's issuer is not accepted")
    })?;
    let dn = subject_dn(chain.leaf.as_ref())
        .map_err(|_| ClientAuthError::InvalidClient("the TLS client certificate is unusable"))?;
    match &client.tls_client_auth_subject_dn {
        Some(registered) if *registered == dn => Ok(()),
        _ => Err(ClientAuthError::InvalidClient(
            "the TLS client certificate's subject is not the registered one",
        )),
    }
}

/// The unverified `iss` of an assertion: only to find the client whose keys verify it.
fn assertion_issuer(a: &str) -> Option<String> {
    use base64::Engine as _;
    let p64 = a.split('.').nth(1)?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(p64)
        .ok()?;
    let v: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    v.get("iss")?.as_str().map(str::to_owned)
}

/// The audiences a client assertion may name: the issuer, the two token endpoint URLs and the two
/// PAR endpoint URLs (RFC 7523 §3; RFC 9126 §2).
fn assertion_audiences(cfg: &crate::OidcConfig) -> [String; 5] {
    [
        cfg.issuer_text(),
        cfg.public_url("/oauth2/token"),
        cfg.cert_url("/oauth2/token"),
        cfg.public_url("/oauth2/par"),
        cfg.cert_url("/oauth2/par"),
    ]
}

/// Whether an assertion's `aud` (a string or an array) names one of `auds`.
fn audience_ok(aud: Option<&serde_json::Value>, auds: &[String]) -> bool {
    match aud {
        Some(serde_json::Value::String(v)) => auds.contains(v),
        Some(serde_json::Value::Array(vs)) => vs
            .iter()
            .filter_map(serde_json::Value::as_str)
            .any(|v| auds.iter().any(|a| a == v)),
        _ => false,
    }
}

/// RFC 7523 §3: signed with a key in `jwks`, `iss = sub = client_id`, `aud` the issuer, a token
/// endpoint URL or a PAR endpoint URL, `exp` in the future and at most the configured lifetime away, `jti`
/// single use.
async fn check_assertion(
    p: &Provider,
    client: &Client,
    a: &str,
    now: OffsetDateTime,
) -> Result<(), ClientAuthError> {
    let bad = ClientAuthError::InvalidClient("the client assertion is not valid");
    let keys = client.jwks.as_ref().ok_or(bad.clone())?;
    let algs = [Alg::ES256, Alg::RS256];
    let header = peek_header(a).map_err(|_| bad.clone())?;
    let claims = if header.get("kid").is_some() {
        verify_compact(a, keys, &algs, None).map(|(_, c)| c)
    } else {
        keys.keys
            .iter()
            .map(|k| verify_with_jwk(a, k, &algs, None))
            .find(Result::is_ok)
            .unwrap_or(Err(JwsError::UnknownKid))
            .map(|(_, c)| c)
    }
    .map_err(|_| bad.clone())?;
    let id = client.client_id.as_str();
    let s = |n: &str| claims.get(n).and_then(serde_json::Value::as_str);
    if s("iss") != Some(id) || s("sub") != Some(id) {
        return Err(bad);
    }
    if !audience_ok(claims.get("aud"), &assertion_audiences(&p.cfg)) {
        return Err(bad);
    }
    let exp = claims
        .get("exp")
        .and_then(serde_json::Value::as_i64)
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .ok_or(bad.clone())?;
    if exp <= now || exp > now + p.cfg.flow.assertion_max_lifetime {
        return Err(bad);
    }
    let jti = s("jti").filter(|j| !j.is_empty()).ok_or(bad.clone())?;
    match p
        .account
        .private
        .replay()
        .first_use(ReplayKind::Assertion, id, jti, exp, now)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(ClientAuthError::InvalidClient(
            "the client assertion was already used",
        )),
        Err(e) => {
            tracing::warn!(error = %e, "assertion replay check unavailable");
            Err(ClientAuthError::Unavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cfg() -> crate::OidcConfig {
        crate::OidcConfig {
            issuer: "https://sigillr.example.org".parse().unwrap(),
            cert_origin: "https://login.sigillr.example.org".parse().unwrap(),
            dcr_initial_token_hashes: vec![],
            flow: crate::FlowConfig::default(),
        }
    }

    /// FTR-009 R-1, R-2 support: an assertion may name either PAR URL (RFC 9126 §2), as well as
    /// the issuer and the token URLs; anything else is refused.
    #[test]
    fn assertion_audience_accepts_par_urls() {
        let auds = assertion_audiences(&cfg());
        for ok in [
            "https://sigillr.example.org",
            "https://sigillr.example.org/oauth2/token",
            "https://login.sigillr.example.org/oauth2/token",
            "https://sigillr.example.org/oauth2/par",
            "https://login.sigillr.example.org/oauth2/par",
        ] {
            assert!(audience_ok(Some(&json!(ok)), &auds), "{ok}");
        }
        assert!(audience_ok(
            Some(&json!([
                "https://x.example",
                "https://login.sigillr.example.org/oauth2/par"
            ])),
            &auds
        ));
        assert!(!audience_ok(
            Some(&json!("https://sigillr.example.org/oauth2/authorize")),
            &auds
        ));
        assert!(!audience_ok(Some(&json!(1)), &auds));
        assert!(!audience_ok(None, &auds));
    }

    fn public_client(exempt: Option<bool>, source: crate::clients::ClientSource) -> Client {
        let meta = crate::clients::ClientMetadata {
            client_id: Some("sigstore".into()),
            client_name: Some("Sigstore".into()),
            client_type: Some("public".into()),
            token_endpoint_auth_method: Some("none".into()),
            redirect_uris: Some(vec!["http://127.0.0.1/auth/callback".into()]),
            dpop_exempt: exempt,
            ..Default::default()
        };
        crate::clients::validate(meta, source).expect("a public client")
    }

    /// DEF-046 R-4: a public client that is not `dpop_exempt`, or one registered by DCR even
    /// when it asked for the exemption, still needs a DPoP proof; only the operator's exempt
    /// client goes without one, unbound.
    #[test]
    fn public_client_without_dpop_still_refused() {
        use crate::clients::ClientSource;
        let missing = Err(ClientAuthError::InvalidDpop(DpopError::Missing));
        for c in [
            public_client(None, ClientSource::Operator),
            public_client(Some(false), ClientSource::Operator),
            public_client(Some(true), ClientSource::Dcr),
        ] {
            assert_eq!(without_proof(&c), missing, "{c:?}");
            assert_eq!(
                ClientAuthError::InvalidDpop(DpopError::Missing).code(),
                "invalid_dpop_proof"
            );
        }
        let exempt = public_client(Some(true), ClientSource::Operator);
        assert_eq!(without_proof(&exempt), Ok(Binding::None));
    }
}

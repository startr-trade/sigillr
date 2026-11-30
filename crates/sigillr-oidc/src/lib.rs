//! sigillr-oidc: the OpenID Connect provider's public face (ADR-0003).
//!
//! Compact JWS signing and verification, ES256 and RS256 only ([`jws`]), and public JSON Web
//! Keys with their RFC 7638 thumbprints ([`jwks`]), the provider's signing keys with their
//! rotation ([`keys`]), the discovery document ([`discovery`]) and the routes that serve it and
//! the JWKS ([`routes`]), and the client registry ([`clients`]) with Dynamic Client
//! Registration ([`dcr`]). Every signature goes through `sigillr-pki::crypto`; this crate names no
//! crypto backend.

use std::sync::Arc;

use sigillr_account::AccountDeps;
use sigillr_pki::TrustAnchors;
use url::Url;

pub mod authorisations;
pub mod authorize;
pub mod client_auth;
pub mod clients;
pub mod dcr;
pub mod discovery;
pub mod dpop;
pub mod end_session;
pub mod gc;
pub mod introspect;
pub mod jwks;
pub mod jws;
pub mod keys;
pub mod limiter;
pub mod logout;
pub mod logout_token;
pub mod par;
pub mod pkce;
pub mod refresh;
pub mod revoke;
pub mod routes;
pub mod rs;
pub mod ssrf;
pub mod token;
pub mod token_lookup;
pub mod tokens;
pub mod userinfo;

pub use client_auth::{
    Binding, ClientAuth, ClientAuthError, ClientRequest, ParClient, authenticate, authenticate_par,
};
pub use clients::{
    AuthMethod, Client, ClientFileError, ClientId, ClientMetadata, ClientRegistry, ClientSource,
    ClientType, DcrError, GrantType, MetadataError, redirect_matches, validate, validate_with,
};
pub use dcr::{InitialToken, new_initial_token};
pub use discovery::Discovery;
pub use dpop::{DpopError, DpopProof, verify_proof};
pub use gc::{GC_JOB, gc_job};
pub use jwks::{Jwk, JwkError, JwkParams, JwkSet};
pub use jws::{Alg, Header, JwsError, peek_header, sign_compact, verify_compact, verify_with_jwk};
pub use keys::{KeyError, KeyPolicy, ROTATION_LOCK, RotationReport, SigningKeys, rotation_job};
pub use limiter::ClientLimiter;
pub use routes::{cert_host_routes, public_routes};
pub use tokens::{Acr, Amr, LifetimeError, Scope, TokenLifetimes};

/// The OpenAPI description of the provider's JSON endpoints that the contract carries:
/// discovery, the JWKS and client registration (FEAT-018 T4), and the token endpoint and
/// userinfo (B-035, B-057), token revocation and introspection (FEAT-029), from the real
/// handlers' annotations.
pub fn openapi() -> utoipa::openapi::OpenApi {
    #[derive(utoipa::OpenApi)]
    #[openapi(paths(
        routes::discovery_doc,
        routes::jwks,
        dcr::register,
        token::token,
        par::push,
        userinfo::userinfo_get,
        userinfo::userinfo_post,
        authorisations::api_list,
        authorisations::api_revoke,
        revoke::revoke,
        introspect::introspect
    ))]
    struct Doc;
    <Doc as utoipa::OpenApi>::openapi()
}

/// Every method and path [`openapi`] describes, as the routers mount them (all on the public host;
/// token, PAR, userinfo, revocation and introspection again as the certificate host's mTLS
/// aliases), for the contract test.
pub fn route_table() -> Vec<(&'static str, &'static str)> {
    vec![
        ("GET", "/.well-known/openid-configuration"),
        ("GET", "/oauth2/jwks.json"),
        ("POST", "/oauth2/register"),
        ("POST", "/oauth2/token"),
        ("POST", "/oauth2/par"),
        ("GET", "/oauth2/userinfo"),
        ("POST", "/oauth2/userinfo"),
        ("GET", "/v1/me/authorisations"),
        ("DELETE", "/v1/me/authorisations/{client_id}"),
        ("POST", "/oauth2/revoke"),
        ("POST", "/oauth2/introspect"),
    ]
}

/// What the provider is configured with.
#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// The issuer: the public origin (`SIGILLR_PUBLIC_ORIGIN`).
    pub issuer: Url,
    /// The certificate host's origin (`SIGILLR_CERT_ORIGIN`), where the authorisation endpoint
    /// and the mTLS endpoint aliases live; in single-host mode, the issuer.
    pub cert_origin: Url,
    /// The SHA-256 hashes of the accepted initial access tokens
    /// (`SIGILLR_DCR_INITIAL_TOKEN_HASHES`); empty: every registration is refused.
    pub dcr_initial_token_hashes: Vec<[u8; 32]>,
    /// The authorisation code flow's lifetimes and bounds (FEAT-019).
    pub flow: FlowConfig,
}

/// The authorisation code flow's settings (FEAT-019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowConfig {
    /// The code, ID token and access token lifetimes.
    pub lifetimes: TokenLifetimes,
    /// How long the consent screen's transaction is accepted (`SIGILLR_AUTHORIZE_TXN_TTL`).
    pub txn_ttl: time::Duration,
    /// The oldest DPoP proof accepted (`SIGILLR_DPOP_MAX_AGE`).
    pub dpop_max_age: time::Duration,
    /// How far ahead of the clock a DPoP proof may be (`SIGILLR_DPOP_SKEW`).
    pub dpop_skew: time::Duration,
    /// The longest a client assertion may live (`SIGILLR_CLIENT_ASSERTION_MAX_LIFETIME`).
    pub assertion_max_lifetime: time::Duration,
    /// A grant not refreshed for this long ends (`SIGILLR_REFRESH_IDLE`, FEAT-020).
    pub refresh_idle: time::Duration,
    /// The longest a grant lives, before its login certificate's end
    /// (`SIGILLR_REFRESH_ABSOLUTE`, FEAT-020).
    pub refresh_absolute: time::Duration,
    /// How long a pushed authorisation request is accepted (`SIGILLR_PAR_LIFETIME`, FTR-009).
    pub par_lifetime: time::Duration,
    /// Whether every client must push its authorisation requests (`SIGILLR_REQUIRE_PAR`,
    /// FTR-009); a client's own `require_pushed_authorization_requests` applies either way.
    pub require_par: bool,
    /// The longest token the revocation and introspection endpoints parse
    /// (`SIGILLR_INTROSPECTION_MAX_TOKEN_BYTES`, FEAT-029); a longer one is not recognised.
    pub introspection_max_token_bytes: usize,
    /// The requests a second each client may make to revocation and introspection
    /// (`SIGILLR_OIDC_CLIENT_RPS`, FEAT-029), per replica.
    pub client_rps: u32,
}

impl Default for FlowConfig {
    /// The Design's defaults: 60 s, 5 min and 10 min; 10 min, 60 s, 5 s and 5 min; 7 d and 30 d;
    /// a 60 s pushed request lifetime, and pushing not required; tokens up to 8 192 bytes
    /// introspected, 50 requests a second per client.
    fn default() -> Self {
        Self {
            lifetimes: TokenLifetimes::default(),
            txn_ttl: time::Duration::minutes(10),
            dpop_max_age: time::Duration::seconds(60),
            dpop_skew: time::Duration::seconds(5),
            assertion_max_lifetime: time::Duration::minutes(5),
            refresh_idle: refresh::MAX_REFRESH_IDLE,
            refresh_absolute: refresh::MAX_REFRESH_ABSOLUTE,
            par_lifetime: time::Duration::seconds(60),
            require_par: false,
            introspection_max_token_bytes: 8192,
            client_rps: 50,
        }
    }
}

impl OidcConfig {
    /// The issuer as it appears in tokens and discovery: the origin with no trailing slash.
    pub fn issuer_text(&self) -> String {
        self.issuer.origin().ascii_serialization()
    }

    /// `path` on the issuer's (public) host.
    pub fn public_url(&self, path: &str) -> String {
        format!("{}{path}", self.issuer_text())
    }

    /// `path` on the certificate host.
    pub fn cert_url(&self, path: &str) -> String {
        format!("{}{path}", self.cert_origin.origin().ascii_serialization())
    }
}

/// The provider: its configuration, its signing keys, its clients and the account dependencies. The flow
/// items add their handles.
pub struct Provider {
    /// The configuration.
    pub cfg: Arc<OidcConfig>,
    /// The signing keys.
    pub keys: Arc<SigningKeys>,
    /// The registered clients.
    pub clients: Arc<ClientRegistry>,
    /// The private store, index, clock and audit sink.
    pub account: Arc<AccountDeps>,
    /// The operator's accepted issuers only (`SIGILLR_ACCEPTED_ISSUERS`), for `tls_client_auth`
    /// (RFC 8705 §2.1). The public roots are never trusted here: `tls_client_auth` matches a
    /// subject DN, which any public CA could issue (FTR-012).
    pub client_trust: Arc<TrustAnchors>,
    /// The login trust set (operator and public roots), for the refresh re-check.
    pub person_trust: Arc<TrustAnchors>,
    /// The per-client request limit of revocation and introspection (FEAT-029).
    pub limiter: Arc<ClientLimiter>,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("cfg", &self.cfg)
            .field("keys", &self.keys)
            .field("clients", &self.clients)
            .finish_non_exhaustive()
    }
}

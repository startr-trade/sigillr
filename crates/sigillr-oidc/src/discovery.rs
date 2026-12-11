//! The discovery document (OpenID Connect Discovery 1.0, RFC 8414), built from [`OidcConfig`],
//! so every URL follows `SIGILLR_PUBLIC_ORIGIN` and `SIGILLR_CERT_ORIGIN` (B-029).
//!
//! It advertises only the authorisation code and refresh token grants, PKCE S256, and the openid
//! and offline_access scopes. There is no profile, email, phone or address member anywhere, no
//! `token` or `id_token` response type, and no `none` or `HS*` algorithm. Later items add their
//! own members; none removes one.

use serde::Serialize;

use crate::OidcConfig;

/// The mTLS endpoint aliases (RFC 8705 §5), on the certificate host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct MtlsAliases {
    /// The token endpoint for clients that authenticate with a certificate.
    pub token_endpoint: String,
    /// The userinfo endpoint for certificate-bound access tokens.
    pub userinfo_endpoint: String,
    /// The PAR endpoint for clients that authenticate with a certificate (RFC 9126 §5, FTR-009).
    pub pushed_authorization_request_endpoint: String,
    /// The revocation endpoint for clients that authenticate with a certificate (FEAT-029).
    pub revocation_endpoint: String,
    /// The introspection endpoint for clients that authenticate with a certificate (FEAT-029).
    pub introspection_endpoint: String,
}

/// `/.well-known/openid-configuration`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, utoipa::ToSchema)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: String,
    pub jwks_uri: String,
    pub registration_endpoint: String,
    pub scopes_supported: Vec<&'static str>,
    pub response_types_supported: Vec<&'static str>,
    pub response_modes_supported: Vec<&'static str>,
    pub grant_types_supported: Vec<&'static str>,
    pub subject_types_supported: Vec<&'static str>,
    pub id_token_signing_alg_values_supported: Vec<&'static str>,
    pub token_endpoint_auth_methods_supported: Vec<&'static str>,
    pub token_endpoint_auth_signing_alg_values_supported: Vec<&'static str>,
    pub code_challenge_methods_supported: Vec<&'static str>,
    pub claims_supported: Vec<&'static str>,
    pub acr_values_supported: Vec<&'static str>,
    pub prompt_values_supported: Vec<&'static str>,
    pub request_parameter_supported: bool,
    pub request_uri_parameter_supported: bool,
    pub authorization_response_iss_parameter_supported: bool,
    pub tls_client_certificate_bound_access_tokens: bool,
    pub dpop_signing_alg_values_supported: Vec<&'static str>,
    pub mtls_endpoint_aliases: MtlsAliases,
    /// Back-Channel Logout 1.0 (FEAT-028): logout tokens go to each client's
    /// `backchannel_logout_uri`.
    pub backchannel_logout_supported: bool,
    /// No `sid` is sent: a logout token for `sub` ends every session of the user at the client.
    pub backchannel_logout_session_supported: bool,
    /// Pushed Authorization Requests (RFC 9126 §5, FTR-009), on the public host for public
    /// clients; confidential clients use the mTLS alias.
    pub pushed_authorization_request_endpoint: String,
    /// Whether every client must push its requests (`SIGILLR_REQUIRE_PAR`); a client's own
    /// `require_pushed_authorization_requests` applies either way.
    pub require_pushed_authorization_requests: bool,
    /// RP-Initiated Logout 1.0 (FTR-009), on the certificate host: ends the client's
    /// authorisation for the person, who confirms with their certificate.
    pub end_session_endpoint: String,
    /// Token revocation (RFC 7009, FEAT-029), on the public host for public clients;
    /// confidential clients use the mTLS alias.
    pub revocation_endpoint: String,
    /// How a client authenticates at revocation: as at the token endpoint.
    pub revocation_endpoint_auth_methods_supported: Vec<&'static str>,
    /// Token introspection (RFC 7662, FEAT-029), for confidential clients, which use the mTLS
    /// alias.
    pub introspection_endpoint: String,
    /// How a client authenticates at introspection: confidential methods only.
    pub introspection_endpoint_auth_methods_supported: Vec<&'static str>,
}

/// The signing algorithms, everywhere one is advertised.
const ALGS: [&str; 2] = ["ES256", "RS256"];

impl Discovery {
    /// The document for `cfg`.
    pub fn new(cfg: &OidcConfig) -> Self {
        Self {
            issuer: cfg.issuer_text(),
            authorization_endpoint: cfg.cert_url("/oauth2/authorize"),
            token_endpoint: cfg.public_url("/oauth2/token"),
            userinfo_endpoint: cfg.public_url("/oauth2/userinfo"),
            jwks_uri: cfg.public_url("/oauth2/jwks.json"),
            registration_endpoint: cfg.public_url("/oauth2/register"),
            scopes_supported: vec!["openid", "offline_access"],
            response_types_supported: vec!["code"],
            response_modes_supported: vec!["query"],
            grant_types_supported: vec!["authorization_code", "refresh_token"],
            subject_types_supported: vec!["public"],
            id_token_signing_alg_values_supported: ALGS.to_vec(),
            token_endpoint_auth_methods_supported: vec![
                "none",
                "private_key_jwt",
                "tls_client_auth",
                "self_signed_tls_client_auth",
            ],
            token_endpoint_auth_signing_alg_values_supported: ALGS.to_vec(),
            code_challenge_methods_supported: vec!["S256"],
            claims_supported: vec![
                "iss",
                "sub",
                "aud",
                "exp",
                "iat",
                "auth_time",
                "nonce",
                "acr",
                "amr",
            ],
            acr_values_supported: vec!["urn:sigillr:acr:self-asserted", "urn:sigillr:acr:verified"],
            prompt_values_supported: vec!["none", "login", "consent"],
            request_parameter_supported: false,
            request_uri_parameter_supported: false,
            authorization_response_iss_parameter_supported: true,
            tls_client_certificate_bound_access_tokens: true,
            dpop_signing_alg_values_supported: ALGS.to_vec(),
            mtls_endpoint_aliases: MtlsAliases {
                token_endpoint: cfg.cert_url("/oauth2/token"),
                userinfo_endpoint: cfg.cert_url("/oauth2/userinfo"),
                pushed_authorization_request_endpoint: cfg.cert_url("/oauth2/par"),
                revocation_endpoint: cfg.cert_url("/oauth2/revoke"),
                introspection_endpoint: cfg.cert_url("/oauth2/introspect"),
            },
            backchannel_logout_supported: true,
            backchannel_logout_session_supported: false,
            pushed_authorization_request_endpoint: cfg.public_url("/oauth2/par"),
            require_pushed_authorization_requests: cfg.flow.require_par,
            end_session_endpoint: cfg.cert_url("/oauth2/logout"),
            revocation_endpoint: cfg.public_url("/oauth2/revoke"),
            revocation_endpoint_auth_methods_supported: vec![
                "none",
                "private_key_jwt",
                "tls_client_auth",
                "self_signed_tls_client_auth",
            ],
            introspection_endpoint: cfg.public_url("/oauth2/introspect"),
            introspection_endpoint_auth_methods_supported: vec![
                "private_key_jwt",
                "tls_client_auth",
                "self_signed_tls_client_auth",
            ],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://sigillr.example.org".parse().unwrap(),
            cert_origin: "https://login.sigillr.example.org".parse().unwrap(),
            dcr_initial_token_hashes: Vec::new(),
            flow: crate::FlowConfig::default(),
        }
    }

    #[test]
    fn urls_follow_both_origins() {
        let d = Discovery::new(&cfg());
        assert_eq!(d.issuer, "https://sigillr.example.org");
        assert_eq!(
            d.authorization_endpoint,
            "https://login.sigillr.example.org/oauth2/authorize"
        );
        assert_eq!(d.jwks_uri, "https://sigillr.example.org/oauth2/jwks.json");
        assert_eq!(
            d.mtls_endpoint_aliases.token_endpoint,
            "https://login.sigillr.example.org/oauth2/token"
        );
        assert_eq!(
            d.pushed_authorization_request_endpoint,
            "https://sigillr.example.org/oauth2/par"
        );
        assert_eq!(
            d.mtls_endpoint_aliases
                .pushed_authorization_request_endpoint,
            "https://login.sigillr.example.org/oauth2/par"
        );
        assert_eq!(
            d.end_session_endpoint,
            "https://login.sigillr.example.org/oauth2/logout"
        );
        assert!(!d.require_pushed_authorization_requests);
        let mut c = cfg();
        c.flow.require_par = true;
        assert!(Discovery::new(&c).require_pushed_authorization_requests);
    }

    /// R-1 support: the document advertises back-channel logout, without sessions.
    #[test]
    fn discovery_advertises_backchannel_logout() {
        let v = serde_json::to_value(Discovery::new(&cfg())).unwrap();
        assert_eq!(v["backchannel_logout_supported"], true);
        assert_eq!(v["backchannel_logout_session_supported"], false);
    }

    /// R-1 support: the revocation and introspection endpoints and their authentication
    /// methods are advertised, on the public host and as mTLS aliases; introspection offers no
    /// `none`.
    #[test]
    fn discovery_advertises_revocation_and_introspection() {
        let v = serde_json::to_value(Discovery::new(&cfg())).unwrap();
        assert_eq!(
            v["revocation_endpoint"],
            "https://sigillr.example.org/oauth2/revoke"
        );
        assert_eq!(
            v["introspection_endpoint"],
            "https://sigillr.example.org/oauth2/introspect"
        );
        assert_eq!(
            v["mtls_endpoint_aliases"]["revocation_endpoint"],
            "https://login.sigillr.example.org/oauth2/revoke"
        );
        assert_eq!(
            v["mtls_endpoint_aliases"]["introspection_endpoint"],
            "https://login.sigillr.example.org/oauth2/introspect"
        );
        let methods = |m: &str| -> Vec<String> {
            serde_json::from_value(v[m].clone()).expect("a list of methods")
        };
        assert_eq!(
            methods("revocation_endpoint_auth_methods_supported"),
            [
                "none",
                "private_key_jwt",
                "tls_client_auth",
                "self_signed_tls_client_auth"
            ]
        );
        assert_eq!(
            methods("introspection_endpoint_auth_methods_supported"),
            [
                "private_key_jwt",
                "tls_client_auth",
                "self_signed_tls_client_auth"
            ]
        );
    }
}

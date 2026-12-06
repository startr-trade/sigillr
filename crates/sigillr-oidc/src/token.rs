//! The token endpoint (`POST /oauth2/token`, on the public host for public clients and on the
//! certificate host's alias for confidential ones): the authorisation code grant, and the
//! refresh grant ([`crate::refresh`], FEAT-020).
//!
//! The exchange is one private-store transaction ([`sigillr_private::Codes::begin_redeem`]):
//! the code row is locked; a used code revokes the grant made from it (R-2, ADR-0003); an
//! expired one (`now ≥ expires_at`, strict at the code lifetime), another client or redirect
//! URI, or a PKCE verifier that does not match is `invalid_grant`. Then the grant is created
//! (superseding any earlier live one, Q-8), the ID token is signed with the client's algorithm
//! and the access token with ES256, and the access token's row is inserted. A signing key that
//! is unavailable answers `503` and consumes nothing.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Form, State};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::header::{ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, StatusCode};
use serde_json::json;
use sigillr_model::{Actor, AuditEvent, Subject};
use sigillr_pki::crypto::{random_bytes, sha256};
use sigillr_private::{NewAccessToken, NewGrant, PrivateError};
use sigillr_web::{ConnInfo, HostRole};
use url::Url;

use crate::client_auth::{Binding, ClientAuth, ClientAuthError, ClientRequest, authenticate};
use crate::clients::GrantType;
use crate::jws::{Alg, peek_header};
use crate::pkce;
use crate::refresh::RefreshOutcome;
use crate::rs::AT_TYP;
use crate::tokens::{Acr, Amr, Scope, access_token_claims, id_token_claims, scope_text};
use crate::{Provider, clients::ClientId};

/// The configured URL of `path` on the host the connection was opened for.
pub(crate) fn endpoint(p: &Provider, conn: Option<&ConnInfo>, path: &str) -> Url {
    let text = match conn.map(|c| c.role) {
        Some(HostRole::Certificate) => p.cfg.cert_url(path),
        _ => p.cfg.public_url(path),
    };
    text.parse().expect("configured origins are URLs")
}

/// Any origin may read the answer (B-056); nothing is cached.
pub(crate) fn uncached(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    res
}

/// An OAuth error answer (RFC 6749 §5.2).
pub(crate) fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut res = uncached(
        (
            status,
            axum::Json(json!({ "error": error, "error_description": description })),
        )
            .into_response(),
    );
    if status == StatusCode::UNAUTHORIZED {
        res.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer error=\"invalid_client\""),
        );
    }
    if status == StatusCode::SERVICE_UNAVAILABLE {
        res.headers_mut()
            .insert(http::header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    res
}

fn invalid_grant(description: &str) -> Response {
    oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", description)
}

fn unavailable() -> Response {
    oauth_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
        "try again later",
    )
}

pub(crate) fn client_auth_error(e: &ClientAuthError) -> Response {
    let status = match e {
        ClientAuthError::InvalidClient(_) => StatusCode::UNAUTHORIZED,
        ClientAuthError::InvalidDpop(_) | ClientAuthError::InvalidRequest(_) => {
            StatusCode::BAD_REQUEST
        }
        ClientAuthError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
    };
    oauth_error(status, e.code(), &e.description())
}

fn issued(kind: &'static str, binding: &Binding) {
    let binding = match binding {
        Binding::Certificate { .. } => "mtls",
        Binding::Dpop { .. } => "dpop",
        Binding::None => "none",
    };
    tracing::info!(target: "sigillr_oidc_tokens_issued_total", kind, binding, "token issued");
}

/// The form of a code exchange (RFC 6749 §4.1.3, RFC 7636, RFC 7523) or a refresh (RFC 6749 §6).
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct TokenRequest {
    /// `authorization_code` or `refresh_token`.
    pub grant_type: String,
    /// `authorization_code`: the code from the authorisation response.
    pub code: Option<String>,
    /// `authorization_code`: the PKCE verifier.
    pub code_verifier: Option<String>,
    /// `authorization_code`: the redirect URI of the authorisation request.
    pub redirect_uri: Option<String>,
    /// `refresh_token`: the newest refresh token; it is single-use.
    pub refresh_token: Option<String>,
    /// `refresh_token`: a subset of the scopes granted; all of them when absent.
    pub scope: Option<String>,
    /// The client (a public client always sends it).
    pub client_id: Option<String>,
    /// `urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (`private_key_jwt`).
    pub client_assertion_type: Option<String>,
    /// The client assertion (`private_key_jwt`).
    pub client_assertion: Option<String>,
}

/// The tokens.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct TokenResponse {
    /// The access token (RFC 9068), bound by `cnf`.
    pub access_token: String,
    /// `DPoP` for a DPoP binding, `Bearer` for a certificate binding or an unbound token
    /// (a `dpop_exempt` client's, which no resource server accepts).
    pub token_type: String,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    /// The ID token: identity claims only `iss` and `sub`. Only from the code exchange; a
    /// refresh returns none (Core §12.2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    /// The next refresh token, when `offline_access` was granted (FEAT-020). Single-use: keep
    /// only the newest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// The scopes of the access token.
    pub scope: String,
}

/// An OAuth error (RFC 6749 §5.2).
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct OAuthError {
    /// The error code.
    pub error: String,
    /// What went wrong.
    pub error_description: String,
}

/// `POST /oauth2/token`.
#[utoipa::path(
    post,
    path = "/oauth2/token",
    tag = "oidc",
    operation_id = "token",
    description = "The authorization code grant with PKCE S256, and the refresh grant. Public \
                   clients call it on the public host with a DPoP proof (`DPoP` header); \
                   confidential clients call the certificate host's alias \
                   (`mtls_endpoint_aliases.token_endpoint`) over mTLS \
                   (`self_signed_tls_client_auth`, `tls_client_auth`, or `private_key_jwt` with \
                   a TLS client certificate). A refresh token is single-use and rotates: \
                   presenting a used one ends the whole authorisation; a public client's refresh \
                   needs a proof from the DPoP key it logged in with.",
    request_body(content = TokenRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 200, description = "The bound access token; from a code exchange also the ID token; with `offline_access` the next refresh token.", body = TokenResponse),
        (status = 400, description = "`invalid_request`, `invalid_grant`, `invalid_scope`, `unsupported_grant_type` or `invalid_dpop_proof`", body = OAuthError),
        (status = 401, description = "`invalid_client`", body = OAuthError),
        (status = 503, description = "`temporarily_unavailable` (with `Retry-After`): no signing key, no private store, or no fresh revocation answer for the login certificate; the code or refresh token is not consumed and may be presented again", body = OAuthError)
    )
)]
pub async fn token(
    State(p): State<Arc<Provider>>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let conn = conn.as_ref().map(|c| &c.0);
    let url = endpoint(&p, conn, "/oauth2/token");
    let refreshing = match form.get("grant_type").map(String::as_str) {
        Some("authorization_code") => false,
        Some("refresh_token") => true,
        Some(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "unsupported_grant_type",
                "only authorization_code and refresh_token are offered here",
            );
        }
        None => {
            return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", "no grant_type");
        }
    };
    let auth = match authenticate(
        &p,
        ClientRequest {
            conn,
            headers: &headers,
            method: &Method::POST,
            endpoint: &url,
            form: &form,
        },
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(error = e.code(), "client authentication refused");
            return client_auth_error(&e);
        }
    };
    if refreshing {
        refresh_grant(&p, &auth, &form).await
    } else {
        code_grant(&p, &auth, &form).await
    }
}

async fn refresh_grant(
    p: &Provider,
    auth: &ClientAuth,
    form: &HashMap<String, String>,
) -> Response {
    let Some(presented) = form.get("refresh_token").filter(|t| !t.is_empty()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "refresh_token is required",
        );
    };
    let scope = form.get("scope").map(String::as_str);
    let resource = form.get("resource").map(String::as_str);
    match crate::refresh::refresh(p, auth, presented, scope, resource).await {
        RefreshOutcome::Issued(t) => {
            issued("access_token", &auth.binding);
            issued("refresh_token", &auth.binding);
            uncached(axum::Json(t).into_response())
        }
        RefreshOutcome::Refused(e) => {
            oauth_error(StatusCode::BAD_REQUEST, &e.error, &e.error_description)
        }
        RefreshOutcome::Unavailable { retry_after } => {
            let mut res = unavailable();
            if let Ok(v) = HeaderValue::from_str(&retry_after.whole_seconds().to_string()) {
                res.headers_mut().insert(http::header::RETRY_AFTER, v);
            }
            res
        }
    }
}

async fn code_grant(p: &Provider, auth: &ClientAuth, form: &HashMap<String, String>) -> Response {
    let client_id = auth.client.client_id.as_str();
    let (Some(code), Some(verifier), Some(redirect)) = (
        form.get("code"),
        form.get("code_verifier"),
        form.get("redirect_uri"),
    ) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "code, code_verifier and redirect_uri are required",
        );
    };
    let store = &p.account.private;
    let redemption = match store.codes().begin_redeem(&sha256(code.as_bytes())).await {
        Ok(Some(r)) => r,
        Ok(None) => return invalid_grant("unknown code"),
        Err(e) => {
            tracing::warn!(error = %e, "code store unavailable");
            return unavailable();
        }
    };
    let now = p.account.clock.now();
    let row = redemption.row().clone();
    if row.used_at.is_some() {
        match redemption.refuse_reuse(now).await {
            Ok(ended) => {
                tracing::warn!(client_id, "authorization code reused; its grant revoked");
                tracing::info!(target: "sigillr_oidc_code_reuse_total", "code reuse");
                p.account.audit.emit(AuditEvent {
                    kind: "oidc.code_reuse",
                    at: now,
                    actor: Actor::Service,
                    subjects: std::iter::once(Subject::Client(client_id.to_owned()))
                        .chain(ended.map(|g| Subject::Grant(g.id.to_string())))
                        .collect(),
                    correlation_id: None,
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "code reuse could not be recorded");
                return unavailable();
            }
        }
        return invalid_grant("the code was already used");
    }
    let c = &row.code;
    let redirect_ok = Url::parse(redirect)
        .ok()
        .zip(Url::parse(&c.redirect_uri).ok())
        .is_some_and(|(a, b)| a == b);
    let refusal = if now >= c.expires_at {
        Some("the code has expired")
    } else if c.client_id != client_id {
        Some("the code was issued to another client")
    } else if !redirect_ok {
        Some("redirect_uri differs from the authorization request")
    } else if !pkce::verify(verifier, &c.code_challenge) {
        Some("the code_verifier does not match")
    } else if c
        .dpop_jkt
        .as_ref()
        .is_some_and(|jkt| auth.dpop.as_ref().is_none_or(|d| &d.jkt != jkt))
    {
        Some("the code is bound to another DPoP key")
    } else {
        None
    };
    if let Some(why) = refusal {
        let _ = redemption.abandon().await;
        return invalid_grant(why);
    }

    let life = &p.cfg.flow.lifetimes;
    let sub = c.user_id.clone();
    let scopes: BTreeSet<Scope> = c
        .scopes
        .iter()
        .filter_map(|s| Scope::from_name(s))
        .collect();
    let amr: Vec<Amr> = c.amr.iter().filter_map(|a| Amr::from_name(a)).collect();
    let acr = Acr::from_name(&c.acr).unwrap_or(Acr::SelfAsserted);
    let aud: Url = match c.resource.as_deref().and_then(|r| r.parse().ok()) {
        Some(r) => r,
        None => auth
            .client
            .allowed_resources
            .first()
            .cloned()
            .unwrap_or_else(|| p.cfg.issuer.clone()),
    };
    let jti = URL_SAFE_NO_PAD.encode(random_bytes::<16>());
    let id_claims = id_token_claims(
        &p.cfg.issuer,
        &sub,
        &ClientId(client_id.to_owned()),
        now,
        life,
        c.auth_time,
        c.nonce.as_deref(),
        acr,
        &amr,
    );
    let at_claims = access_token_claims(
        &p.cfg.issuer,
        &sub,
        &aud,
        &ClientId(client_id.to_owned()),
        &scopes,
        &jti,
        now,
        life,
        &auth.binding,
    );
    let signed = async {
        let id = p
            .keys
            .sign(auth.client.id_token_alg, Some("JWT"), &id_claims)
            .await?;
        let at = p.keys.sign(Alg::ES256, Some(AT_TYP), &at_claims).await?;
        Ok::<_, crate::KeyError>((id, at))
    };
    let (id_token, access_token) = match signed.await {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, client_id, "no signing key; nothing issued");
            let _ = redemption.abandon().await;
            return unavailable();
        }
    };
    let kid = peek_header(&access_token)
        .ok()
        .and_then(|h| h.get("kid").and_then(|k| k.as_str()).map(str::to_owned))
        .unwrap_or_default();
    let grant = NewGrant {
        user_id: sub.clone(),
        client_id: client_id.to_owned(),
        scopes: c.scopes.clone(),
        login_key: c.login_key,
        expires_at: (now + p.cfg.flow.refresh_absolute).min(c.login_cert_not_after),
        resource: c.resource.clone(),
    };
    let row = NewAccessToken {
        jti: jti.clone(),
        client_id: client_id.to_owned(),
        kid,
        issued_at: now,
        expires_at: now + life.access_token,
    };
    let g = match redemption.complete(grant, &row, now).await {
        Ok(g) => g,
        Err(PrivateError::Conflict(_)) => return invalid_grant("the code was already used"),
        Err(e) => {
            tracing::warn!(error = %e, "code exchange not committed");
            return unavailable();
        }
    };
    p.account.audit.emit(AuditEvent {
        kind: "oidc.grant_created",
        at: now,
        actor: Actor::User(sub),
        subjects: vec![
            Subject::Client(client_id.to_owned()),
            Subject::Grant(g.id.to_string()),
        ],
        correlation_id: None,
    });
    issued("id_token", &auth.binding);
    issued("access_token", &auth.binding);
    // FEAT-020: a refresh token when `offline_access` was granted to a client that may refresh.
    // If it cannot be issued the login still succeeds, without one.
    let refresh_token = if scopes.contains(&Scope::OfflineAccess)
        && auth.client.grant_types.contains(&GrantType::RefreshToken)
    {
        match crate::refresh::issue_first(p, &g, &auth.binding).await {
            Ok(t) => {
                issued("refresh_token", &auth.binding);
                Some(t)
            }
            Err(_) => None,
        }
    } else {
        None
    };
    tracing::info!(client_id, jti = %jti, "tokens issued");
    let mut body = json!({
        "access_token": access_token,
        "token_type": token_type(&auth.binding),
        "expires_in": life.access_token.whole_seconds(),
        "id_token": id_token,
        "scope": scope_text(&scopes),
    });
    if let Some(t) = &refresh_token {
        body["refresh_token"] = json!(t.expose());
    }
    uncached(axum::Json(body).into_response())
}

/// `DPoP` for a DPoP binding, `Bearer` for a certificate binding or none (DEF-046).
pub(crate) fn token_type(binding: &Binding) -> &'static str {
    match binding {
        Binding::Dpop { .. } => "DPoP",
        Binding::Certificate { .. } => "Bearer",
        Binding::None => "Bearer",
    }
}

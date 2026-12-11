//! RP-Initiated Logout 1.0 (FTR-009): `GET` and `POST /oauth2/logout`, and the decision
//! `POST /oauth2/logout/decision`, on the certificate host.
//!
//! Sigillr keeps no login session, so what a relying party's logout ends is **that client's
//! authorisation (its grant) for the person**, after they log in with their certificate and
//! confirm. No back-channel notice is sent ([`RevokeReason::RpLogout`] tells no one).
//!
//! 1. [`check_request`]: the `id_token_hint` is required and verified against
//!    [`crate::keys::SigningKeys::hint_keys`] (its `exp` is not checked, §2); `iss` is this
//!    issuer; `aud` names one client, which must equal a given `client_id` and be registered; a
//!    `post_logout_redirect_uri` must match a registered one exactly (§3).
//! 2. Any refusal is a page (`400`, `503` when unavailable), never a redirect (§4).
//! 3. The certificate login; a refusal is the login refusal page.
//! 4. A certificate of another identity than the hint's `sub` is refused; nothing changes.
//! 5. The confirmation, whose form carries the request and a form token bound to the
//!    certificate. Nothing is stored: the decision re-checks everything.
//!
//! The decision ends the grant on **End it**, keeps it on **Keep it**, and either way returns to
//! the registered address with `state`, or shows the result. No hint, reference or `state` is
//! logged.

use std::collections::HashMap;

use axum::Extension;
use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use http::{HeaderMap, StatusCode};
use sigillr_model::{Actor, AuditEvent, Subject, UserId};
use sigillr_private::RevokeReason;
use sigillr_web::pages::authorize::login_refused_page;
use sigillr_web::pages::end_session::{
    EndSessionError, EndSessionView, FORM_END_SESSION, confirm_page, done_page, error_page,
    error_page_with,
};
use sigillr_web::{ConnInfo, csrf};
use url::Url;

use crate::Provider;
use crate::authorize::{CertState, RawParams, session_of, staple, wants_json};
use crate::clients::{Client, ClientId, post_logout_matches};
use crate::jwks::JwkSet;
use crate::jws::{Alg, peek_header, verify_compact};

/// A logout request that passed [`check_request`].
#[derive(Debug, Clone)]
pub struct LogoutRequest {
    /// The client the hint was issued to.
    pub client: Client,
    /// The person the hint names.
    pub sub: UserId,
    /// Where to return, a registered post-logout redirect URI.
    pub post_logout_redirect_uri: Option<Url>,
    /// The client's `state`, returned as is.
    pub state: Option<String>,
}

/// Why a logout request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogoutRefusal {
    /// No `id_token_hint`.
    NoHint,
    /// The hint does not verify, or its `iss`, `aud` or `sub` is unusable.
    BadHint,
    /// `client_id` is not the hint's `aud` (§2 MUST).
    ClientMismatch,
    /// The hint's `aud` is no registered client.
    UnknownClient,
    /// The `post_logout_redirect_uri` is not registered for the client (§3).
    BadRedirect,
    /// The keys or the client registry cannot be reached.
    Unavailable,
}

impl LogoutRefusal {
    fn page(self) -> EndSessionError {
        match self {
            LogoutRefusal::NoHint => EndSessionError::NoHint,
            LogoutRefusal::BadHint | LogoutRefusal::ClientMismatch => EndSessionError::Unreadable,
            LogoutRefusal::UnknownClient | LogoutRefusal::BadRedirect => {
                EndSessionError::BadReturnAddress
            }
            LogoutRefusal::Unavailable => EndSessionError::Unavailable,
        }
    }
}

/// The decision's form: the request as received, the form token and the choice.
#[derive(Debug, serde::Deserialize)]
pub struct EndSessionForm {
    /// The ID token hint.
    pub id_token_hint: String,
    /// The client, when the request named it.
    #[serde(default)]
    pub client_id: Option<String>,
    /// The return address, when the request gave one.
    #[serde(default)]
    pub post_logout_redirect_uri: Option<String>,
    /// The client's `state`.
    #[serde(default)]
    pub state: Option<String>,
    /// The form token.
    pub csrf: String,
    /// `end` or `keep`.
    pub choice: String,
}

/// The request parameters carried from the confirmation to the decision.
const CARRIED: [&str; 4] = [
    "id_token_hint",
    "client_id",
    "post_logout_redirect_uri",
    "state",
];

fn count(client_id: Option<&str>, result: &'static str) {
    tracing::info!(
        target: "sigillr_oidc_authorizations_total",
        client_id = client_id.unwrap_or(""),
        result,
        "end session"
    );
}

/// Step 1b and 1c, pure: the hint verifies under `keys` (its `exp` is not checked), its `iss`
/// is `issuer`, its `aud` is one string (or a one-element array) equal to `client_id` when one
/// was given, and its `sub` is a user_id. Returns `(aud, sub)`.
pub fn check_hint(
    hint: &str,
    keys: &JwkSet,
    issuer: &str,
    client_id: Option<&str>,
) -> Result<(String, UserId), LogoutRefusal> {
    peek_header(hint).map_err(|_| LogoutRefusal::BadHint)?;
    let (_, claims) = verify_compact(hint, keys, &[Alg::ES256, Alg::RS256], None)
        .map_err(|_| LogoutRefusal::BadHint)?;
    if claims.get("iss").and_then(serde_json::Value::as_str) != Some(issuer) {
        return Err(LogoutRefusal::BadHint);
    }
    let aud = match claims.get("aud") {
        Some(serde_json::Value::String(a)) => a.clone(),
        Some(serde_json::Value::Array(a)) if a.len() == 1 => {
            a[0].as_str().ok_or(LogoutRefusal::BadHint)?.to_owned()
        }
        _ => return Err(LogoutRefusal::BadHint),
    };
    let sub = claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| UserId::from_registry(s).ok())
        .ok_or(LogoutRefusal::BadHint)?;
    if client_id.is_some_and(|c| c != aud) {
        return Err(LogoutRefusal::ClientMismatch);
    }
    Ok((aud, sub))
}

/// Steps 1a to 1e; pure apart from the client lookup and the key snapshot.
pub async fn check_request(
    p: &Provider,
    params: &RawParams,
) -> Result<LogoutRequest, LogoutRefusal> {
    let get = |k: &str| params.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let hint = get("id_token_hint").ok_or(LogoutRefusal::NoHint)?;
    let keys = p
        .keys
        .hint_keys(p.cfg.flow.refresh_absolute)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "no key set to check an ID token hint against");
            LogoutRefusal::Unavailable
        })?;
    let (aud, sub) = check_hint(hint, &keys, &p.cfg.issuer_text(), get("client_id"))?;
    let client = match p.clients.get(&ClientId(aud)).await {
        Ok(Some(c)) => c,
        Ok(None) => return Err(LogoutRefusal::UnknownClient),
        Err(e) => {
            tracing::warn!(error = %e, "client registry unavailable");
            return Err(LogoutRefusal::Unavailable);
        }
    };
    let post_logout_redirect_uri = match get("post_logout_redirect_uri") {
        None => None,
        Some(u) if post_logout_matches(&client, u) => {
            Some(u.parse().map_err(|_| LogoutRefusal::BadRedirect)?)
        }
        Some(_) => return Err(LogoutRefusal::BadRedirect),
    };
    Ok(LogoutRequest {
        client,
        sub,
        post_logout_redirect_uri,
        state: get("state").map(str::to_owned),
    })
}

/// `GET /oauth2/logout` (certificate host): checks, logs in, shows the confirmation.
pub async fn end_session_get(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Query(params): Query<RawParams>,
) -> Response {
    show(&s, conn.as_ref().map(|c| &c.0), &headers, &params).await
}

/// `POST /oauth2/logout` (form-encoded): as [`end_session_get`].
pub async fn end_session_post(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(params): Form<RawParams>,
) -> Response {
    show(&s, conn.as_ref().map(|c| &c.0), &headers, &params).await
}

async fn show(
    s: &CertState,
    conn: Option<&ConnInfo>,
    headers: &HeaderMap,
    params: &RawParams,
) -> Response {
    let p = &s.provider;
    let req = match check_request(p, params).await {
        Ok(r) => r,
        Err(why) => {
            count(None, "logout_refused");
            return error_page(why.page());
        }
    };
    let chain = conn.and_then(|c| c.chain.clone());
    let who = match s
        .app
        .login
        .login(chain.as_deref(), staple(headers).as_deref())
        .await
    {
        Ok(who) => who,
        Err(r) => return login_refused_page(&r, None, wants_json(headers)),
    };
    let client_id = req.client.client_id.as_str();
    if who.user_id != req.sub {
        count(Some(client_id), "logout_other_identity");
        return error_page(EndSessionError::OtherIdentity);
    }
    let now = p.account.clock.now();
    let hidden = CARRIED
        .iter()
        .filter_map(|k| params.get(*k).map(|v| ((*k).to_owned(), v.clone())))
        .collect();
    count(Some(client_id), "logout_screen_shown");
    confirm_page(&EndSessionView {
        client_name: req.client.client_name.clone(),
        user_id: who.user_id.as_str().to_owned(),
        return_host: req
            .post_logout_redirect_uri
            .as_ref()
            .and_then(Url::host_str)
            .map(str::to_owned),
        hidden,
        csrf: csrf::issue(&s.app.csrf, &session_of(&who), FORM_END_SESSION, now),
    })
}

/// `POST /oauth2/logout/decision` (same-origin guard, form token `end_session`).
pub async fn decision(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(f): Form<EndSessionForm>,
) -> Response {
    let p = &s.provider;
    let chain = conn.as_ref().and_then(|c| c.0.chain.clone());
    let who = match s
        .app
        .login
        .login(chain.as_deref(), staple(&headers).as_deref())
        .await
    {
        Ok(who) => who,
        Err(r) => return login_refused_page(&r, None, wants_json(&headers)),
    };
    let now = p.account.clock.now();
    if csrf::verify(
        &s.app.csrf,
        &session_of(&who),
        FORM_END_SESSION,
        &f.csrf,
        now,
    )
    .is_err()
    {
        return error_page_with(StatusCode::FORBIDDEN, EndSessionError::Unreadable);
    }
    let mut params: RawParams = HashMap::new();
    params.insert("id_token_hint".into(), f.id_token_hint.clone());
    for (k, v) in [
        ("client_id", &f.client_id),
        ("post_logout_redirect_uri", &f.post_logout_redirect_uri),
        ("state", &f.state),
    ] {
        if let Some(v) = v {
            params.insert(k.into(), v.clone());
        }
    }
    let req = match check_request(p, &params).await {
        Ok(r) => r,
        Err(why) => {
            count(None, "logout_refused");
            return error_page(why.page());
        }
    };
    let client_id = req.client.client_id.as_str();
    if who.user_id != req.sub {
        count(Some(client_id), "logout_other_identity");
        return error_page(EndSessionError::OtherIdentity);
    }
    let ended = match f.choice.as_str() {
        "end" => {
            let grants = match p
                .account
                .private
                .grants()
                .revoke_for_client(&who.user_id, client_id, RevokeReason::RpLogout, now)
                .await
            {
                Ok(g) => g,
                Err(e) => {
                    tracing::warn!(error = %e, "grants not ended");
                    return error_page(EndSessionError::Unavailable);
                }
            };
            for g in &grants {
                p.account.audit.emit(AuditEvent {
                    kind: "oidc.grant_ended_by_client_logout",
                    at: now,
                    actor: Actor::User(who.user_id.clone()),
                    subjects: vec![
                        Subject::Client(client_id.to_owned()),
                        Subject::Grant(g.id.to_string()),
                    ],
                    correlation_id: None,
                });
            }
            if grants.is_empty() {
                count(Some(client_id), "logout_nothing_to_end");
            } else {
                count(Some(client_id), "logout_ended");
            }
            !grants.is_empty()
        }
        "keep" => {
            count(Some(client_id), "logout_kept");
            false
        }
        _ => return error_page(EndSessionError::Unreadable),
    };
    match req.post_logout_redirect_uri {
        Some(mut to) => {
            if let Some(state) = &req.state {
                to.query_pairs_mut().append_pair("state", state);
            }
            Redirect::to(to.as_str()).into_response()
        }
        None => done_page(&req.client.client_name, ended),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sigillr_pki::crypto::PrivateKey;

    use super::*;
    use crate::jwks::Jwk;
    use crate::jws::sign_compact;

    const ISS: &str = "https://sigillr.example.org";

    fn key() -> (PrivateKey, Jwk) {
        let k = PrivateKey::generate_p256().expect("a key");
        let jwk = Jwk::from_public(&k.public_key().expect("public"), Alg::ES256);
        (k, jwk)
    }

    fn hint(k: &PrivateKey, jwk: &Jwk, claims: serde_json::Value) -> String {
        sign_compact(
            Alg::ES256,
            jwk.kid.as_deref().expect("kid"),
            Some("JWT"),
            &claims,
            k,
        )
        .expect("sign")
    }

    /// FTR-009 R-3 support: a bad signature, a wrong `iss` and `client_id` ≠ `aud` are refused;
    /// a hint past its `exp` is accepted (§2).
    #[test]
    fn end_session_hint_checks() {
        let (k, jwk) = key();
        let (other, other_jwk) = key();
        let set = JwkSet {
            keys: vec![jwk.clone()],
        };
        let claims =
            |iss: &str| json!({"iss": iss, "aud": "rp", "sub": "alice", "iat": 1, "exp": 2});
        let expired = hint(&k, &jwk, claims(ISS));
        let (aud, sub) = check_hint(&expired, &set, ISS, None).expect("an expired hint is fine");
        assert_eq!((aud.as_str(), sub.as_str()), ("rp", "alice"));
        assert!(check_hint(&expired, &set, ISS, Some("rp")).is_ok());
        assert_eq!(
            check_hint(&expired, &set, ISS, Some("other")).unwrap_err(),
            LogoutRefusal::ClientMismatch
        );
        assert_eq!(
            check_hint(
                &hint(&k, &jwk, claims("https://evil.example")),
                &set,
                ISS,
                None
            )
            .unwrap_err(),
            LogoutRefusal::BadHint
        );
        // Signed by a key that is not in the set, under the set's kid, or under its own.
        let mut forged_jwk = other_jwk.clone();
        forged_jwk.kid = jwk.kid.clone();
        assert_eq!(
            check_hint(&hint(&other, &forged_jwk, claims(ISS)), &set, ISS, None).unwrap_err(),
            LogoutRefusal::BadHint
        );
        assert_eq!(
            check_hint(&hint(&other, &other_jwk, claims(ISS)), &set, ISS, None).unwrap_err(),
            LogoutRefusal::BadHint
        );
        assert_eq!(
            check_hint("not.a.token", &set, ISS, None).unwrap_err(),
            LogoutRefusal::BadHint
        );
        let two_auds = hint(
            &k,
            &jwk,
            json!({"iss": ISS, "aud": ["rp", "x"], "sub": "alice"}),
        );
        assert_eq!(
            check_hint(&two_auds, &set, ISS, None).unwrap_err(),
            LogoutRefusal::BadHint
        );
        let one_aud = hint(&k, &jwk, json!({"iss": ISS, "aud": ["rp"], "sub": "alice"}));
        assert!(check_hint(&one_aud, &set, ISS, None).is_ok());
    }
}

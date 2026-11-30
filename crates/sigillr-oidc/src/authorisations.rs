//! The user's authorisations (FEAT-027): each client they signed into, listed and revocable on
//! the certificate host.
//!
//! A live grant IS the consent ([`Grant::is_live`]): its scopes, its consent time and its last
//! use. Revoking ends the user's grants of that client through
//! [`sigillr_private::Grants::revoke_for_client`] in one transaction (refresh tokens deleted,
//! access tokens marked revoked, back-channel logout queued), then emits one
//! [`AUTHORISATION_REVOKED`] audit event per ended grant. The next authorisation request of that
//! client finds no live grant and shows the consent screen again.
//!
//! The handlers are here, not in the web crate, because [`ClientRegistry`] (client names) lives
//! in this crate; the pages themselves are `sigillr_web::pages::authorisations` (render only).

use std::borrow::Cow;

use axum::extract::{Form, Path, RawQuery, State};
use axum::response::{IntoResponse, Redirect, Response};
use axum::{Extension, Json};
use http::header::{self, HeaderValue};
use http::{HeaderMap, StatusCode};
use sigillr_account::{AccountDeps, LoggedIn};
use sigillr_model::{Actor, AuditEvent, Subject, UserId};
use sigillr_private::{Grant, PrivateError, RevokeReason};
use time::OffsetDateTime;

use sigillr_web::pages::authorisations::{
    AuthorisationRow, FORM_AUTHORISATION_REVOKE, RefusedWhy, confirm_page, list_page, refused_page,
};
use sigillr_web::pages::authorize::login_refused_page;
use sigillr_web::{ConnInfo, csrf};

use crate::authorize::{CertState, session_of, staple, wants_json};
use crate::clients::{ClientId, ClientRegistry};

/// The audit kind of a revoked authorisation (a literal, never request text).
pub const AUTHORISATION_REVOKED: &str = "authorisation.revoked";

/// One authorisation as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorisationView {
    /// The client's id.
    pub client_id: String,
    /// The client's name; its id when the client is no longer registered.
    pub client_name: String,
    /// The host of the client's first registered redirect URI; empty when unknown.
    pub redirect_host: String,
    /// The scopes the user approved.
    pub scopes: Vec<String>,
    /// When the user consented.
    pub consented_at: OffsetDateTime,
    /// When the grant was last used (created or refreshed).
    pub last_used_at: OffsetDateTime,
}

/// Why listing or revoking failed.
#[derive(Debug, thiserror::Error)]
pub enum AuthorisationError {
    /// The user has no live authorisation of that client.
    #[error("no such authorisation")]
    NotFound,
    /// The private store is unreachable.
    #[error("the private store is unavailable")]
    Unavailable(#[source] PrivateError),
}

impl From<PrivateError> for AuthorisationError {
    fn from(e: PrivateError) -> Self {
        AuthorisationError::Unavailable(e)
    }
}

/// The user's live authorisations, most recently used first, then most recently consented.
/// Only `user`'s grants are read.
pub async fn list(
    d: &AccountDeps,
    clients: &ClientRegistry,
    user: &UserId,
) -> Result<Vec<AuthorisationView>, AuthorisationError> {
    let grants = d.private.grants().list_for_user(user).await?;
    let mut out = Vec::new();
    for g in live_in_order(grants, d.clock.now()) {
        let client = clients.get(&ClientId(g.client_id.clone())).await?;
        let (client_name, redirect_host) = match client {
            Some(c) => (
                c.client_name.clone(),
                c.redirect_uris
                    .first()
                    .and_then(|u| u.host_str())
                    .unwrap_or_default()
                    .to_owned(),
            ),
            None => (g.client_id.clone(), String::new()),
        };
        out.push(AuthorisationView {
            client_id: g.client_id,
            client_name,
            redirect_host,
            scopes: g.scopes,
            consented_at: g.consented_at,
            last_used_at: g.last_used_at,
        });
    }
    Ok(out)
}

/// The live grants of `grants` at `now`, newest `last_used_at` first, then newest
/// `consented_at`.
fn live_in_order(grants: Vec<Grant>, now: OffsetDateTime) -> Vec<Grant> {
    let mut live: Vec<Grant> = grants.into_iter().filter(|g| g.is_live(now)).collect();
    live.sort_by(|a, b| {
        b.last_used_at
            .cmp(&a.last_used_at)
            .then(b.consented_at.cmp(&a.consented_at))
    });
    live
}

/// Revokes the user's authorisation of `client_id`: ends their live grants of it in one
/// transaction, then emits one audit event per ended grant. [`AuthorisationError::NotFound`]
/// when none was live, so a second revoke ends nothing.
pub async fn revoke(
    d: &AccountDeps,
    user: &UserId,
    client_id: &str,
) -> Result<Vec<Grant>, AuthorisationError> {
    let now = d.clock.now();
    let ended = d
        .private
        .grants()
        .revoke_for_client(user, client_id, RevokeReason::User, now)
        .await?;
    if ended.is_empty() {
        return Err(AuthorisationError::NotFound);
    }
    for g in &ended {
        d.audit.emit(revoked_event(user, g, now));
    }
    Ok(ended)
}

/// The audit event of one grant ended by its user.
pub fn revoked_event(user: &UserId, g: &Grant, at: OffsetDateTime) -> AuditEvent {
    AuditEvent {
        kind: AUTHORISATION_REVOKED,
        at,
        actor: Actor::User(user.clone()),
        subjects: vec![
            Subject::Client(g.client_id.clone()),
            Subject::Grant(g.id.to_string()),
        ],
        correlation_id: None,
    }
}

/// A scope in words: `openid` "sign you in", `offline_access` "keep you signed in"; any other
/// scope as it is.
pub fn scope_words(scope: &str) -> Cow<'static, str> {
    match scope {
        "openid" => Cow::Borrowed("sign you in"),
        "offline_access" => Cow::Borrowed("keep you signed in"),
        other => Cow::Owned(other.to_owned()),
    }
}

// ---- The certificate-host handlers -------------------------------------------------------

/// The revoke form: only the form token.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct RevokeForm {
    /// The form token (`authorisation_revoke`).
    #[serde(default)]
    pub csrf: String,
}

/// One authorisation in the JSON answer.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct AuthorisationJson {
    /// The client's id.
    pub client_id: String,
    /// The client's name.
    pub client_name: String,
    /// The scopes the user approved.
    pub scopes: Vec<String>,
    /// When the user consented (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub consented_at: OffsetDateTime,
    /// When the authorisation was last used (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub last_used_at: OffsetDateTime,
}

/// `GET /v1/me/authorisations`.
#[derive(Debug, Clone, serde::Serialize, utoipa::ToSchema)]
pub struct AuthorisationList {
    /// The live authorisations, most recently used first.
    pub authorisations: Vec<AuthorisationJson>,
}

/// The banner of the list after a revoke.
const REVOKED_BANNER: &str =
    "Access revoked. The service asks for your consent again at its next sign-in.";

/// "2026-11-30 12:00 UTC".
fn when(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02} UTC",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute()
    )
}

fn row_of(v: &AuthorisationView) -> AuthorisationRow {
    AuthorisationRow {
        client_id: v.client_id.clone(),
        client_name: v.client_name.clone(),
        redirect_host: v.redirect_host.clone(),
        scopes: v
            .scopes
            .iter()
            .map(|s| scope_words(s).into_owned())
            .collect(),
        consented: when(v.consented_at),
        last_used: when(v.last_used_at),
    }
}

/// Logs the presented certificate in, or the refusal (a page, or JSON when asked for).
async fn login(
    s: &CertState,
    conn: Option<&Extension<ConnInfo>>,
    headers: &HeaderMap,
    json: bool,
) -> Result<LoggedIn, Response> {
    let chain = conn.and_then(|c| c.0.chain.clone());
    s.app
        .login
        .login(chain.as_deref(), staple(headers).as_deref())
        .await
        .map_err(|r| login_refused_page(&r, None, json))
}

fn json_error(status: StatusCode, code: &'static str) -> Response {
    let mut res = (status, Json(serde_json::json!({ "error": code }))).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if status == StatusCode::SERVICE_UNAVAILABLE {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    res
}

fn unavailable(e: &AuthorisationError) -> Response {
    tracing::warn!(error = %e, "authorisations unavailable");
    refused_page(RefusedWhy::Unavailable)
}

/// `GET /me/authorisations`: the list page.
pub async fn list_get(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let who = match login(&s, conn.as_ref(), &headers, wants_json(&headers)).await {
        Ok(w) => w,
        Err(res) => return res,
    };
    let p = &s.provider;
    match list(&p.account, &p.clients, &who.user_id).await {
        Ok(views) => {
            let rows: Vec<AuthorisationRow> = views.iter().map(row_of).collect();
            // The revoke's redirect adds `?revoked=1`; no value from the request is printed.
            let banner = (query.as_deref() == Some(REVOKED_QUERY)).then_some(REVOKED_BANNER);
            list_page(&rows, banner)
        }
        Err(e) => unavailable(&e),
    }
}

/// `GET /me/authorisations/{client_id}/revoke`: the confirmation page; `404` when the user has
/// no live authorisation of that client.
pub async fn confirm_get(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let who = match login(&s, conn.as_ref(), &headers, wants_json(&headers)).await {
        Ok(w) => w,
        Err(res) => return res,
    };
    let p = &s.provider;
    let views = match list(&p.account, &p.clients, &who.user_id).await {
        Ok(v) => v,
        Err(e) => return unavailable(&e),
    };
    let Some(view) = views.iter().find(|v| v.client_id == client_id) else {
        return refused_page(RefusedWhy::NotFound);
    };
    let now = p.account.clock.now();
    let csrf = csrf::issue(
        &s.app.csrf,
        &session_of(&who),
        FORM_AUTHORISATION_REVOKE,
        now,
    );
    confirm_page(&row_of(view), &csrf)
}

/// `POST /me/authorisations/{client_id}/revoke` (same-origin guard, audit gate, form token
/// `authorisation_revoke`): revokes and answers `303` to the list. A second revoke ends nothing
/// and answers the same.
pub async fn revoke_post(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
    Form(f): Form<RevokeForm>,
) -> Response {
    let who = match login(&s, conn.as_ref(), &headers, wants_json(&headers)).await {
        Ok(w) => w,
        Err(res) => return res,
    };
    let p = &s.provider;
    let now = p.account.clock.now();
    if csrf::verify(
        &s.app.csrf,
        &session_of(&who),
        FORM_AUTHORISATION_REVOKE,
        &f.csrf,
        now,
    )
    .is_err()
    {
        return refused_page(RefusedWhy::FormExpired);
    }
    match revoke(&p.account, &who.user_id, &client_id).await {
        Ok(_) | Err(AuthorisationError::NotFound) => {
            Redirect::to(&format!("{LIST_PATH}?{REVOKED_QUERY}")).into_response()
        }
        Err(e) => unavailable(&e),
    }
}

/// The list page's path.
const LIST_PATH: &str = "/me/authorisations";
/// The query of the list reached after a revoke.
const REVOKED_QUERY: &str = "revoked=1";

/// `GET /v1/me/authorisations`.
#[utoipa::path(
    get,
    path = "/v1/me/authorisations",
    tag = "account",
    operation_id = "list_authorisations",
    description = "The services the certificate's identity signed into with Sigillr (its live \
                   authorisations), most recently used first. Needs a bound, valid client \
                   certificate on the certificate host.",
    responses(
        (status = 200, description = "The authorisations.", body = AuthorisationList),
        (status = 401, description = "No certificate, or one bound to no identity."),
        (status = 403, description = "The certificate is not valid (expired, revoked, or its key is revoked)."),
        (status = 503, description = "The private store cannot be reached."),
    )
)]
pub async fn api_list(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
) -> Response {
    let who = match login(&s, conn.as_ref(), &headers, true).await {
        Ok(w) => w,
        Err(res) => return res,
    };
    let p = &s.provider;
    match list(&p.account, &p.clients, &who.user_id).await {
        Ok(views) => {
            let body = AuthorisationList {
                authorisations: views
                    .into_iter()
                    .map(|v| AuthorisationJson {
                        client_id: v.client_id,
                        client_name: v.client_name,
                        scopes: v.scopes,
                        consented_at: v.consented_at,
                        last_used_at: v.last_used_at,
                    })
                    .collect(),
            };
            let mut res = Json(body).into_response();
            res.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            res
        }
        Err(e) => {
            tracing::warn!(error = %e, "authorisations unavailable");
            json_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
    }
}

/// `DELETE /v1/me/authorisations/{client_id}`.
#[utoipa::path(
    delete,
    path = "/v1/me/authorisations/{client_id}",
    tag = "account",
    operation_id = "revoke_authorisation",
    description = "Revokes the identity's authorisation of one client: its refresh tokens end at \
                   once, its access tokens are marked revoked, and the client asks for consent \
                   again at its next sign-in. Needs a bound, valid client certificate on the \
                   certificate host; a cross-origin browser request is refused.",
    params(("client_id" = String, Path, description = "The client's id.")),
    responses(
        (status = 204, description = "Revoked."),
        (status = 401, description = "No certificate, or one bound to no identity."),
        (status = 403, description = "The certificate is not valid, or the request is cross-origin."),
        (status = 404, description = "`not_found`: no live authorisation of that client."),
        (status = 503, description = "The private store or the audit sink cannot be reached."),
    )
)]
pub async fn api_revoke(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Path(client_id): Path<String>,
) -> Response {
    let who = match login(&s, conn.as_ref(), &headers, true).await {
        Ok(w) => w,
        Err(res) => return res,
    };
    match revoke(&s.provider.account, &who.user_id, &client_id).await {
        Ok(_) => StatusCode::NO_CONTENT.into_response(),
        Err(AuthorisationError::NotFound) => json_error(StatusCode::NOT_FOUND, "not_found"),
        Err(e) => {
            tracing::warn!(error = %e, "authorisation not revoked");
            json_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use sigillr_model::{AuditSink, Fingerprint, MemoryAuditSink};
    use sigillr_private::GrantId;
    use time::Duration;
    use time::macros::datetime;

    use super::*;

    const T: OffsetDateTime = datetime!(2026-11-30 12:00 UTC);

    fn grant(n: u8, client: &str, consented: i64, used: i64) -> Grant {
        Grant {
            id: GrantId::from_str(&format!("00000000-0000-4000-8000-0000000000{n:02x}"))
                .expect("a grant id"),
            user_id: UserId::from_registry("list-alice").expect("a user id"),
            client_id: client.to_owned(),
            scopes: vec!["openid".to_owned()],
            login_key: Fingerprint::from_str(&format!("sha256:{}", "ab".repeat(32)))
                .expect("a fingerprint"),
            consented_at: T - Duration::hours(consented),
            last_used_at: T - Duration::hours(used),
            expires_at: T + Duration::days(30),
            revoked: None,
            dpop_jkt: None,
            resource: None,
        }
    }

    /// R-1 support: only live grants, the most recently used first, ties by consent time.
    #[test]
    fn list_authorisations_orders_by_last_use() {
        let mut revoked = grant(4, "gone", 1, 1);
        revoked.revoked = Some((T - Duration::minutes(5), RevokeReason::User));
        let mut expired = grant(5, "old", 1, 1);
        expired.expires_at = T - Duration::seconds(1);
        let got = live_in_order(
            vec![
                grant(1, "a", 10, 9),
                grant(2, "b", 20, 2),
                revoked,
                grant(3, "c", 5, 9),
                expired,
            ],
            T,
        );
        let order: Vec<&str> = got.iter().map(|g| g.client_id.as_str()).collect();
        assert_eq!(order, ["b", "c", "a"]);
    }

    /// R-2 support: the event names the client and the grant, the user as actor, and the
    /// literal kind.
    #[test]
    fn revoke_emits_authorisation_revoked_event() {
        let g = grant(7, "client-a", 1, 1);
        let user = g.user_id.clone();
        let sink = MemoryAuditSink::new();
        sink.emit(revoked_event(&user, &g, T));
        let events = sink.events();
        assert_eq!(events.len(), 1);
        let e = &events[0];
        assert_eq!(e.kind, AUTHORISATION_REVOKED);
        assert_eq!(e.kind, "authorisation.revoked");
        assert_eq!(e.at, T);
        assert_eq!(e.actor, Actor::User(user));
        assert_eq!(
            e.subjects,
            vec![
                Subject::Client("client-a".to_owned()),
                Subject::Grant(g.id.to_string()),
            ]
        );
        assert_eq!(e.correlation_id, None);
        assert_eq!(scope_words("openid"), "sign you in");
        assert_eq!(scope_words("offline_access"), "keep you signed in");
        assert_eq!(scope_words("profile"), "profile");
    }
}

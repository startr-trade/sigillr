//! The authorisation endpoint (`GET` or `POST /oauth2/authorize`, certificate host only) and
//! the consent decision (`POST /oauth2/authorize/decision`).
//!
//! 1. An unknown `client_id`, or a `redirect_uri` missing or not matching, is an error page
//!    (`400`), never a redirect (Core §3.1.2.6).
//! 2. A `request_uri` (FTR-009, RFC 9126 §4) must be a pushed request's reference, unused,
//!    unexpired and pushed by this client; it is consumed, and only its parameters are used
//!    (every other front-channel parameter is ignored). Any other reference is an error page
//!    (`400`, JSON `invalid_request_uri`), never a redirect. The pushed request is validated
//!    again against the client as it is now. A request that was not pushed, from a client
//!    with `require_pushed_authorization_requests` or under `SIGILLR_REQUIRE_PAR`, is
//!    redirected with `invalid_request`.
//! 3. Anything else wrong is redirected with `error`, `error_description`, `state` and `iss`
//!    (RFC 9207); a request without PKCE S256 is `invalid_request` (R-2).
//! 4. The certificate login on this request (R-5): a refusal writes no code; with
//!    `prompt=none` it is redirected (`login_required`, `temporarily_unavailable`), otherwise
//!    shown (`403`, or `503` for an unknown CA status) with a link back to the client.
//! 5. `acr_values`, then [`decide`]: a code at once, the screen, or a refusal.
//!
//! The screen's request is an `oidc_auth_txns` row bound to the certificate's fingerprint; the
//! decision needs that certificate, the form token and an unused, unexpired row.
//!
//! The handlers live here rather than in `sigillr-web` (which renders the screen,
//! `sigillr_web::pages::authorize`) so the web crate need not depend on the provider.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::Extension;
use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};
use sigillr_account::second_factor::{AttemptScope, FactorError, verify_totp};
use sigillr_account::{LoggedIn, Refusal};
use sigillr_pki::crypto::{random_bytes, sha256};
use sigillr_private::{AuthTxn, NewCode};
use sigillr_web::pages::authorize::{
    ConsentView, FORM_AUTHORIZE, consent_page, error_page, login_refused_page, scope_words,
    second_factor_setup_page,
};
use sigillr_web::{AppState, CertSession, ConnInfo, csrf};
use url::Url;

use crate::Provider;
use crate::clients::{Client, ClientId, ClientType, GrantType, redirect_matches};
use crate::pkce::valid_challenge;
use crate::tokens::{Acr, Amr, Scope, scope_text};

/// The parameters of an authorisation request, from the query (`GET`) or the form (`POST`).
pub type RawParams = HashMap<String, String>;

/// The `prompt` values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Prompt {
    /// `none`: no screen may be shown.
    pub none: bool,
    /// `login`: the screen is shown.
    pub login: bool,
    /// `consent`: the screen is shown.
    pub consent: bool,
}

/// A validated authorisation request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeRequest {
    /// The client.
    pub client_id: ClientId,
    /// The redirect URI, matching a registered one.
    pub redirect_uri: Url,
    /// The scopes: `openid`, and `offline_access` when the client may refresh.
    pub scopes: BTreeSet<Scope>,
    /// The client's `state`, returned as is.
    pub state: Option<String>,
    /// The `nonce`, put in the ID token.
    pub nonce: Option<String>,
    /// The PKCE S256 challenge.
    pub code_challenge: String,
    /// The `prompt` values.
    pub prompt: Prompt,
    /// `max_age`.
    pub max_age: Option<u32>,
    /// The requested `acr_values` this provider knows.
    pub acr_values: Vec<Acr>,
    /// Whether the `claims` parameter asks for `amr` `otp` as essential (Q-29).
    pub otp_requested: bool,
    /// The `dpop_jkt` the code is bound to (RFC 9449 §10).
    pub dpop_jkt: Option<String>,
    /// The `resource` (RFC 8707).
    pub resource: Option<Url>,
}

/// An error shown as a page, never redirected (Core §3.1.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EarlyError {
    /// No such client.
    UnknownClient,
    /// `redirect_uri` missing or not registered.
    BadRedirectUri,
    /// A `request_uri` that is not an unused, unexpired reference this client pushed (FTR-009).
    BadRequestUri,
}

impl EarlyError {
    /// A description for a JSON answer (the PAR endpoint's `error_description`).
    pub fn description(self) -> &'static str {
        match self {
            EarlyError::UnknownClient => "unknown client",
            EarlyError::BadRedirectUri => "redirect_uri is missing or not registered",
            EarlyError::BadRequestUri => "request_uri is unknown, expired or already used",
        }
    }
}

/// An error redirected to the client with `state` and `iss`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedirectError {
    /// The OAuth error code.
    pub error: &'static str,
    /// The description.
    pub description: &'static str,
}

impl RedirectError {
    const fn new(error: &'static str, description: &'static str) -> Self {
        Self { error, description }
    }
}

/// Why [`validate`] refused a request: shown (`Early`) or redirected to `to` (`Redirect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// Shown as a page.
    Early(EarlyError),
    /// Redirected.
    Redirect {
        /// The matching redirect URI.
        to: Box<Url>,
        /// The request's `state`.
        state: Option<String>,
        /// The error.
        error: RedirectError,
    },
}

/// What [`decide`] chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Issue a code at once: a live grant covers the request.
    IssueCode,
    /// Show the screen.
    ShowScreen {
        /// Whether a second factor is needed.
        needs_otp: bool,
    },
    /// The request asks for a second factor the person has not set up: the screen says so and
    /// links to setting one up, with no Approve; nothing is issued.
    OfferSecondFactor,
    /// Refuse, redirecting.
    Refuse(RedirectError),
}

/// Why the flow could not go on.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OidcError {
    /// The private store (or another backing service) cannot be reached.
    #[error("temporarily unavailable")]
    Unavailable,
}

/// The claims a `claims` parameter may ask for.
const CLAIMS_ALLOWED: [&str; 3] = ["acr", "amr", "auth_time"];

/// How long a grant may have gone unused and still skip the screen.
const SKIP_SCREEN_WITHIN: time::Duration = time::Duration::days(7);

/// Validates `params` for `client` (Core §3.1.2.1 and the Design's list).
pub fn validate(params: &RawParams, client: &Client) -> Result<AuthorizeRequest, Invalid> {
    let get = |k: &str| params.get(k).map(String::as_str).filter(|v| !v.is_empty());
    let presented = get("redirect_uri").ok_or(Invalid::Early(EarlyError::BadRedirectUri))?;
    if !client
        .redirect_uris
        .iter()
        .any(|r| redirect_matches(r, presented))
    {
        return Err(Invalid::Early(EarlyError::BadRedirectUri));
    }
    let to: Url = presented
        .parse()
        .map_err(|_| Invalid::Early(EarlyError::BadRedirectUri))?;
    let state = get("state").map(str::to_owned);
    let refuse = |error, description| Invalid::Redirect {
        to: Box::new(to.clone()),
        state: state.clone(),
        error: RedirectError::new(error, description),
    };

    if get("response_type") != Some("code") {
        return Err(refuse(
            "unsupported_response_type",
            "only the authorization code flow is offered",
        ));
    }
    if params.contains_key("request") {
        return Err(refuse(
            "request_not_supported",
            "request objects are not supported",
        ));
    }
    if params.contains_key("request_uri") {
        return Err(refuse(
            "request_uri_not_supported",
            "request_uri is not supported",
        ));
    }
    let challenge = get("code_challenge");
    if challenge.is_none()
        || get("code_challenge_method") != Some("S256")
        || !challenge.is_some_and(valid_challenge)
    {
        return Err(refuse("invalid_request", "PKCE with S256 is required"));
    }
    if let Some(jkt) = get("dpop_jkt") {
        if jkt.len() != 43
            || !jkt
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(refuse(
                "invalid_request",
                "dpop_jkt is not a key thumbprint",
            ));
        }
        if client.client_type == ClientType::Confidential {
            return Err(refuse(
                "invalid_request",
                "a confidential client's tokens are bound to its certificate",
            ));
        }
    }
    let mut scopes = BTreeSet::new();
    for name in get("scope")
        .unwrap_or("")
        .split(' ')
        .filter(|s| !s.is_empty())
    {
        match Scope::from_name(name) {
            Some(s) => {
                scopes.insert(s);
            }
            None => {
                return Err(refuse(
                    "invalid_scope",
                    "only openid and offline_access are offered",
                ));
            }
        }
    }
    if !scopes.contains(&Scope::OpenId) {
        return Err(refuse("invalid_scope", "the openid scope is required"));
    }
    if !client.grant_types.contains(&GrantType::RefreshToken) {
        scopes.remove(&Scope::OfflineAccess);
    }
    let otp_requested = match get("claims") {
        None => false,
        Some(text) => claims_request(text).ok_or_else(|| {
            refuse(
                "invalid_request",
                "the claims parameter may ask only for acr, amr and auth_time",
            )
        })?,
    };
    let resource = match get("resource") {
        None => None,
        Some(r) => {
            let u: Url = r
                .parse()
                .map_err(|_| refuse("invalid_target", "the resource is not allowed"))?;
            if !client.allowed_resources.contains(&u) {
                return Err(refuse("invalid_target", "the resource is not allowed"));
            }
            Some(u)
        }
    };
    let mut prompt = Prompt::default();
    let mut others = false;
    for v in get("prompt")
        .unwrap_or("")
        .split(' ')
        .filter(|s| !s.is_empty())
    {
        match v {
            "none" => prompt.none = true,
            "login" => {
                prompt.login = true;
                others = true;
            }
            "consent" => {
                prompt.consent = true;
                others = true;
            }
            _ => others = true,
        }
    }
    if prompt.none && others {
        return Err(refuse(
            "invalid_request",
            "prompt=none cannot be combined with another value",
        ));
    }
    let max_age = match get("max_age") {
        None => None,
        Some(m) => Some(
            m.parse::<u32>()
                .map_err(|_| refuse("invalid_request", "max_age must be a number of seconds"))?,
        ),
    };
    let acr_values = get("acr_values")
        .unwrap_or("")
        .split(' ')
        .filter_map(Acr::from_name)
        .collect();
    Ok(AuthorizeRequest {
        client_id: client.client_id.clone(),
        redirect_uri: to,
        scopes,
        state,
        nonce: get("nonce").map(str::to_owned),
        code_challenge: challenge.unwrap_or_default().to_owned(),
        prompt,
        max_age,
        acr_values,
        otp_requested,
        dpop_jkt: get("dpop_jkt").map(str::to_owned),
        resource,
    })
}

/// Reads a `claims` parameter: `Some(otp_requested)` when it asks only for `acr`, `amr` and
/// `auth_time`; `None` otherwise.
fn claims_request(text: &str) -> Option<bool> {
    let v: Value = serde_json::from_str(text).ok()?;
    let top = v.as_object()?;
    let mut otp = false;
    for (member, asked) in top {
        if member != "id_token" && member != "userinfo" {
            return None;
        }
        let asked = match asked {
            Value::Null => continue,
            Value::Object(m) => m,
            _ => return None,
        };
        for (claim, how) in asked {
            if !CLAIMS_ALLOWED.contains(&claim.as_str()) {
                return None;
            }
            if member == "id_token"
                && claim == "amr"
                && how.get("essential") == Some(&Value::Bool(true))
                && how.get("values") == Some(&json!(["otp"]))
            {
                otp = true;
            }
        }
    }
    Some(otp)
}

impl AuthorizeRequest {
    /// The request as stored in an authorisation transaction.
    pub fn to_json(&self) -> Value {
        json!({
            "client_id": self.client_id.as_str(),
            "redirect_uri": self.redirect_uri.as_str(),
            "scopes": self.scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            "state": self.state,
            "nonce": self.nonce,
            "code_challenge": self.code_challenge,
            "prompt": [self.prompt.none, self.prompt.login, self.prompt.consent],
            "max_age": self.max_age,
            "acr_values": self.acr_values.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
            "otp_requested": self.otp_requested,
            "dpop_jkt": self.dpop_jkt,
            "resource": self.resource.as_ref().map(Url::as_str),
        })
    }

    /// The request [`AuthorizeRequest::to_json`] stored; `None` if `v` is not one.
    pub fn from_json(v: &Value) -> Option<Self> {
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        let opt = |k: &str| s(k).map(str::to_owned);
        let prompt = v.get("prompt")?.as_array()?;
        let flag = |i: usize| prompt.get(i).and_then(Value::as_bool);
        Some(Self {
            client_id: ClientId(s("client_id")?.to_owned()),
            redirect_uri: s("redirect_uri")?.parse().ok()?,
            scopes: v
                .get("scopes")?
                .as_array()?
                .iter()
                .map(|x| x.as_str().and_then(Scope::from_name))
                .collect::<Option<_>>()?,
            state: opt("state"),
            nonce: opt("nonce"),
            code_challenge: s("code_challenge")?.to_owned(),
            prompt: Prompt {
                none: flag(0)?,
                login: flag(1)?,
                consent: flag(2)?,
            },
            max_age: v
                .get("max_age")
                .and_then(Value::as_u64)
                .and_then(|m| u32::try_from(m).ok()),
            acr_values: v
                .get("acr_values")?
                .as_array()?
                .iter()
                .filter_map(|x| x.as_str().and_then(Acr::from_name))
                .collect(),
            otp_requested: v.get("otp_requested")?.as_bool()?,
            dpop_jkt: opt("dpop_jkt"),
            resource: s("resource").and_then(|r| r.parse().ok()),
        })
    }
}

/// Whether `acr_values` allows the identity's level: none asked, or some asked level at or
/// below it (`self-asserted` < `verified`).
fn acr_allows(req: &AuthorizeRequest, level: Acr) -> bool {
    req.acr_values.is_empty() || req.acr_values.iter().any(|a| *a <= level)
}

/// Chooses between a code at once, the screen, and a refusal. The screen is skipped only when
/// a live grant of this person and client covers the scopes and was used within 7 days,
/// `prompt` is neither `login` nor `consent`, `max_age` is not `0`, no second factor is needed,
/// and the login carries no notice. With `prompt=none` the screen becomes `consent_required`
/// (`interaction_required` when a second factor is needed). A second factor asked for and not
/// set up gives [`Decision::OfferSecondFactor`] (the person's decision of 2026-11-28).
pub async fn decide(
    p: &Provider,
    req: &AuthorizeRequest,
    who: &LoggedIn,
) -> Result<Decision, OidcError> {
    // FTR-022: a provisional identity signs in, until the reserved names reach their limit.
    if is_provisional(who)
        && let Some(refused) =
            provisional_refusal(sigillr_account::provisional::may_sign_in(&p.account).await)
    {
        return Ok(Decision::Refuse(refused));
    }
    if !acr_allows(req, Acr::of(who.proofing)) {
        return Ok(Decision::Refuse(RedirectError::new(
            "access_denied",
            "the identity's proofing level is below what was asked",
        )));
    }
    // The second factor (FEAT-032) is asked only when the request asks for it (Q-29).
    let needs_otp = req.otp_requested;
    let forced = req.prompt.login || req.prompt.consent || req.max_age == Some(0);
    let mut skip = !forced && !needs_otp && who.notices.is_empty();
    if skip {
        let now = p.account.clock.now();
        let grant = p
            .account
            .private
            .grants()
            .find_live(&who.user_id, req.client_id.as_str(), now)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "grant lookup failed");
                OidcError::Unavailable
            })?;
        skip = grant.is_some_and(|g| {
            req.scopes
                .iter()
                .all(|s| g.scopes.iter().any(|x| x == s.as_str()))
                && now - g.last_used_at < SKIP_SCREEN_WITHIN
        });
    }
    if needs_otp && !req.prompt.none {
        let status = sigillr_account::second_factor::status(&p.account, &who.user_id)
            .await
            .map_err(|e| {
                tracing::warn!(error = %e, "second factor status unavailable");
                OidcError::Unavailable
            })?;
        if !status.enrolled() {
            return Ok(Decision::OfferSecondFactor);
        }
    }
    Ok(match (skip, req.prompt.none) {
        (true, _) => Decision::IssueCode,
        (false, false) => Decision::ShowScreen { needs_otp },
        (false, true) if needs_otp => Decision::Refuse(RedirectError::new(
            "interaction_required",
            "a second factor is needed",
        )),
        (false, true) => Decision::Refuse(RedirectError::new(
            "consent_required",
            "the person has not consented",
        )),
    })
}

/// Whether `who` logged in with a provisional registration's key (FTR-022).
fn is_provisional(who: &LoggedIn) -> bool {
    who.notices
        .iter()
        .any(|n| matches!(n, sigillr_account::LoginNotice::Provisional { .. }))
}

/// The refusal of a provisional identity's sign-in when the reserved names are at their limit
/// (FTR-022): `access_denied`, naming `identity_provisional`.
fn provisional_refusal(may_sign_in: bool) -> Option<RedirectError> {
    (!may_sign_in).then(|| {
        RedirectError::new(
            "access_denied",
            "identity_provisional: the identity is not published yet",
        )
    })
}

/// Stores a new code (32 random bytes, kept as its SHA-256, valid for the code lifetime) and
/// returns `redirect_uri?code=…&state=…&iss=…`.
pub async fn issue_code(
    p: &Provider,
    req: &AuthorizeRequest,
    who: &LoggedIn,
    amr: &[Amr],
) -> Result<Url, OidcError> {
    let now = p.account.clock.now();
    let code = URL_SAFE_NO_PAD.encode(random_bytes::<32>());
    let row = NewCode {
        code_hash: sha256(code.as_bytes()),
        client_id: req.client_id.as_str().to_owned(),
        redirect_uri: req.redirect_uri.as_str().to_owned(),
        user_id: who.user_id.clone(),
        scopes: req.scopes.iter().map(|s| s.as_str().to_owned()).collect(),
        nonce: req.nonce.clone(),
        code_challenge: req.code_challenge.clone(),
        auth_time: who.auth_time,
        amr: amr.iter().map(|a| a.as_str().to_owned()).collect(),
        acr: Acr::of(who.proofing).as_str().to_owned(),
        dpop_jkt: req.dpop_jkt.clone(),
        resource: req.resource.as_ref().map(|r| r.as_str().to_owned()),
        login_key: who.key_fingerprint,
        login_cert_not_after: who.cert_not_after,
        created_at: now,
        expires_at: now + p.cfg.flow.lifetimes.code,
    };
    p.account.private.codes().insert(&row).await.map_err(|e| {
        tracing::warn!(error = %e, "code not stored");
        OidcError::Unavailable
    })?;
    // FTR-022: a provisional identity that signed in somewhere is used: its name is reserved for
    // ever if the registration then expires. The ID token's claims stay `iss` and `sub`.
    if is_provisional(who)
        && let Err(e) = p
            .account
            .private
            .provisional()
            .mark_used(&who.user_id)
            .await
    {
        tracing::warn!(error = %e, "provisional registration not marked used");
    }
    tracing::info!(client_id = %req.client_id.as_str(), "authorization code issued");
    let mut to = req.redirect_uri.clone();
    {
        let mut q = to.query_pairs_mut();
        q.append_pair("code", &code);
        if let Some(s) = &req.state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", &p.cfg.issuer_text());
    }
    Ok(to)
}

/// What the certificate host's authorisation routes share.
#[derive(Clone)]
pub struct CertState {
    /// The web app's state: the login check, the form-token key, the clock.
    pub app: AppState,
    /// The provider.
    pub provider: Arc<Provider>,
}

/// `to` with `error`, `error_description`, `state` and `iss` (RFC 9207).
pub fn error_redirect(
    p: &Provider,
    to: &Url,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> Url {
    let mut to = to.clone();
    {
        let mut q = to.query_pairs_mut();
        q.append_pair("error", error);
        q.append_pair("error_description", description);
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", &p.cfg.issuer_text());
    }
    to
}

fn see_other(to: &Url) -> Response {
    Redirect::to(to.as_str()).into_response()
}

fn count(result: &'static str) {
    tracing::info!(target: "sigillr_oidc_authorizations_total", result, "authorization");
}

/// The client's stapled OCSP response (`sigillr-ocsp-staple`, FEAT-017 R-4), decoded as the
/// certificate host's own login extractor does.
pub(crate) fn staple(headers: &HeaderMap) -> Option<Vec<u8>> {
    let text = headers
        .get(sigillr_web::auth::OCSP_STAPLE_HEADER)?
        .to_str()
        .ok()?;
    data_encoding::BASE64URL_NOPAD
        .decode(text.trim().trim_end_matches('=').as_bytes())
        .ok()
}

pub(crate) fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"))
}

fn unavailable_page() -> Response {
    error_page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Service unavailable",
        "This site cannot complete the login right now.",
        "Try again in a minute.",
        None,
    )
}

fn early_page(e: EarlyError, json: bool) -> Response {
    if e == EarlyError::BadRequestUri {
        count("request_uri_refused");
        if json {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(json!({
                    "error": "invalid_request_uri",
                    "error_description": e.description(),
                })),
            )
                .into_response();
        }
    } else {
        count("invalid_request");
    }
    let (title, reason) = match e {
        EarlyError::UnknownClient => (
            "Unknown application",
            "The application that sent you here is not registered with this site.",
        ),
        EarlyError::BadRedirectUri => (
            "Invalid return address",
            "The application that sent you here gave a return address it has not registered.",
        ),
        EarlyError::BadRequestUri => (
            "Sign-in link expired",
            "This sign-in link has expired or was already used.",
        ),
    };
    let next = if e == EarlyError::BadRequestUri {
        "Go back to the service and start again."
    } else {
        "Tell the application's operator; nothing was sent back to it."
    };
    error_page(StatusCode::BAD_REQUEST, title, reason, next, None)
}

/// `GET /oauth2/authorize`.
pub async fn authorize_get(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Query(params): Query<RawParams>,
) -> Response {
    authorize(&s, conn.as_ref().map(|c| &c.0), &headers, &params).await
}

/// `POST /oauth2/authorize` (form-encoded).
pub async fn authorize_post(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(params): Form<RawParams>,
) -> Response {
    authorize(&s, conn.as_ref().map(|c| &c.0), &headers, &params).await
}

async fn authorize(
    s: &CertState,
    conn: Option<&ConnInfo>,
    headers: &HeaderMap,
    params: &RawParams,
) -> Response {
    let p = &s.provider;
    let json = wants_json(headers);
    let Some(client_id) = params.get("client_id") else {
        return early_page(EarlyError::UnknownClient, json);
    };
    let client = match p.clients.get(&ClientId(client_id.clone())).await {
        Ok(Some(c)) => c,
        Ok(None) => return early_page(EarlyError::UnknownClient, json),
        Err(e) => {
            tracing::warn!(error = %e, "client registry unavailable");
            return unavailable_page();
        }
    };
    // A pushed request's reference (FTR-009): consumed here, and only its parameters count.
    let pushed_params: RawParams;
    let (effective, pushed) = match params.get("request_uri") {
        None => (params, false),
        Some(uri) => {
            let Some(hash) = crate::par::reference_hash(uri) else {
                return early_page(EarlyError::BadRequestUri, json);
            };
            let now = p.account.clock.now();
            let row = match p
                .account
                .private
                .pushed_requests()
                .take(&hash, client.client_id.as_str(), now)
                .await
            {
                Ok(Some(row)) => row,
                Ok(None) => return early_page(EarlyError::BadRequestUri, json),
                Err(e) => {
                    tracing::warn!(error = %e, "pushed requests unavailable");
                    return unavailable_page();
                }
            };
            pushed_params = match serde_json::from_value(row.params) {
                Ok(m) => m,
                Err(e) => {
                    tracing::error!(error = %e, "stored pushed request unreadable");
                    return unavailable_page();
                }
            };
            (&pushed_params, true)
        }
    };
    let req = match validate(effective, &client) {
        Ok(r) => r,
        Err(Invalid::Early(e)) => return early_page(e, json),
        Err(Invalid::Redirect { to, state, error }) => {
            count(error.error);
            return see_other(&error_redirect(
                p,
                &to,
                state.as_deref(),
                error.error,
                error.description,
            ));
        }
    };
    if !pushed && (client.require_pushed_authorization_requests || p.cfg.flow.require_par) {
        count("invalid_request");
        return see_other(&error_redirect(
            p,
            &req.redirect_uri,
            req.state.as_deref(),
            "invalid_request",
            "this client must push its authorisation requests",
        ));
    }
    let chain = conn.and_then(|c| c.chain.clone());
    let who = match s
        .app
        .login
        .login(chain.as_deref(), staple(headers).as_deref())
        .await
    {
        Ok(who) => who,
        Err(r) => return login_refused(p, &req, &r, json),
    };
    let redirect = |e: RedirectError| {
        count(e.error);
        see_other(&error_redirect(
            p,
            &req.redirect_uri,
            req.state.as_deref(),
            e.error,
            e.description,
        ))
    };
    match decide(p, &req, &who).await {
        Err(OidcError::Unavailable) => unavailable_page(),
        Ok(Decision::Refuse(e)) => redirect(e),
        Ok(Decision::IssueCode) => match issue_code(p, &req, &who, &[Amr::Mtls]).await {
            Ok(to) => {
                count("code_issued");
                see_other(&to)
            }
            Err(OidcError::Unavailable) => unavailable_page(),
        },
        Ok(Decision::ShowScreen { needs_otp }) => {
            show_screen(s, &client, &req, &who, needs_otp).await
        }
        Ok(Decision::OfferSecondFactor) => {
            count("second_factor_setup_offered");
            second_factor_setup_page(
                &client.client_name,
                req.redirect_uri.host_str().unwrap_or_default(),
            )
        }
    }
}

/// A refused certificate login: no code row is written.
fn login_refused(p: &Provider, req: &AuthorizeRequest, r: &Refusal, json: bool) -> Response {
    let unavailable = matches!(r, Refusal::RevocationUnknown | Refusal::Unavailable);
    let error = if unavailable {
        "temporarily_unavailable"
    } else if req.prompt.none {
        "login_required"
    } else {
        "access_denied"
    };
    count(error);
    let back = error_redirect(
        p,
        &req.redirect_uri,
        req.state.as_deref(),
        error,
        "the certificate login was refused",
    );
    if req.prompt.none {
        return see_other(&back);
    }
    login_refused_page(r, Some(back.as_str()), json)
}

pub(crate) fn session_of(who: &LoggedIn) -> CertSession {
    CertSession {
        key_fingerprint: who.key_fingerprint,
        cert_der_sha256: who.cert_der_sha256,
    }
}

async fn show_screen(
    s: &CertState,
    client: &Client,
    req: &AuthorizeRequest,
    who: &LoggedIn,
    needs_otp: bool,
) -> Response {
    let p = &s.provider;
    let now = p.account.clock.now();
    let id = URL_SAFE_NO_PAD.encode(random_bytes::<16>());
    let txn = AuthTxn {
        id: id.clone(),
        key_fingerprint: who.key_fingerprint,
        user_id: who.user_id.clone(),
        request: req.to_json(),
        needs_otp,
        created_at: now,
        expires_at: now + p.cfg.flow.txn_ttl,
        used_at: None,
    };
    if let Err(e) = p.account.private.auth_txns().insert(&txn).await {
        tracing::warn!(error = %e, "authorisation transaction not stored");
        return unavailable_page();
    }
    count("screen_shown");
    consent_page(&ConsentView {
        client_name: client.client_name.clone(),
        redirect_host: req.redirect_uri.host_str().unwrap_or_default().to_owned(),
        scopes: req
            .scopes
            .iter()
            .map(|sc| scope_words(sc.as_str()))
            .collect(),
        user_id: who.user_id.as_str().to_owned(),
        notices: Vec::new(),
        recovery: sigillr_web::pages::recover::notice(&s.app, who),
        needs_otp,
        txn: id,
        csrf: csrf::issue(&s.app.csrf, &session_of(who), FORM_AUTHORIZE, now),
    })
}

/// The consent form.
#[derive(Debug, serde::Deserialize)]
pub struct DecisionForm {
    /// The transaction id.
    pub txn: String,
    /// The form token.
    pub csrf: String,
    /// `approve` or `deny`.
    pub decision: String,
    /// The second factor's code, when asked.
    #[serde(default)]
    pub otp: Option<String>,
}

/// `POST /oauth2/authorize/decision`.
pub async fn decision(
    State(s): State<CertState>,
    conn: Option<Extension<ConnInfo>>,
    headers: HeaderMap,
    Form(form): Form<DecisionForm>,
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
        FORM_AUTHORIZE,
        &form.csrf,
        now,
    )
    .is_err()
    {
        return error_page(
            StatusCode::FORBIDDEN,
            "Form expired",
            "This form has expired or did not come from this site.",
            "Go back to the application and log in again.",
            None,
        );
    }
    // The row must be this certificate's, unused and unexpired; it is marked used only once
    // the decision is made (after the second factor verified), so a mistyped code can be
    // corrected on the same screen.
    let txn = match p.account.private.auth_txns().get(&form.txn).await {
        Ok(Some(t))
            if t.key_fingerprint == who.key_fingerprint
                && t.used_at.is_none()
                && now < t.expires_at =>
        {
            t
        }
        Ok(_) => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "Login expired",
                "This login has expired, was already decided, or was started with another certificate.",
                "Go back to the application and log in again.",
                None,
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "authorisation transaction unavailable");
            return unavailable_page();
        }
    };
    let Some(req) = AuthorizeRequest::from_json(&txn.request) else {
        tracing::error!("stored authorisation request unreadable");
        return unavailable_page();
    };
    let redirect = |error: &'static str, description: &'static str| {
        count(error);
        see_other(&error_redirect(
            p,
            &req.redirect_uri,
            req.state.as_deref(),
            error,
            description,
        ))
    };
    let mut amr = vec![Amr::Mtls];
    if form.decision == "approve" && txn.needs_otp {
        let code = form.otp.as_deref().unwrap_or_default().trim();
        match verify_totp(&p.account, &who.user_id, AttemptScope::Signed, code).await {
            Ok(()) => amr.push(Amr::Otp),
            Err(FactorError::WrongCode) => {
                return error_page(
                    StatusCode::BAD_REQUEST,
                    "Code not accepted",
                    "The code from your authenticator app was not accepted.",
                    "Go back, enter the current code and approve again.",
                    None,
                );
            }
            Err(FactorError::Locked { .. }) => {
                return error_page(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many attempts",
                    "Too many wrong codes were entered for this identity.",
                    "Wait a quarter of an hour, then log in again.",
                    None,
                );
            }
            Err(FactorError::NotEnrolled) => {
                // The factor was removed after the screen was shown: nothing is issued.
                take_txn(p, &txn.id, &who, now).await;
                return redirect(
                    "access_denied",
                    "a second factor is required and none is set up",
                );
            }
            Err(e) => {
                tracing::warn!(error = %e, "second factor unavailable");
                return unavailable_page();
            }
        }
    }
    match p
        .account
        .private
        .auth_txns()
        .take(&txn.id, &who.key_fingerprint, now)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            return error_page(
                StatusCode::BAD_REQUEST,
                "Login expired",
                "This login was already decided.",
                "Go back to the application and log in again.",
                None,
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "authorisation transaction unavailable");
            return unavailable_page();
        }
    }
    if form.decision != "approve" {
        return redirect("access_denied", "the person denied the request");
    }
    match issue_code(p, &req, &who, &amr).await {
        Ok(to) => {
            count("code_issued");
            see_other(&to)
        }
        Err(OidcError::Unavailable) => unavailable_page(),
    }
}

/// Marks the transaction decided, ignoring a failure (the row expires anyway).
async fn take_txn(p: &Provider, id: &str, who: &LoggedIn, now: time::OffsetDateTime) {
    if let Err(e) = p
        .account
        .private
        .auth_txns()
        .take(id, &who.key_fingerprint, now)
        .await
    {
        tracing::warn!(error = %e, "authorisation transaction not marked decided");
    }
}

/// The scopes of a request as one space-separated string.
pub fn request_scope(req: &AuthorizeRequest) -> String {
    scope_text(&req.scopes)
}

#[cfg(test)]
mod tests {

    /// FTR-022 R-16, R-17: a provisional login is recognised by its notice; at the reserved-names
    /// limit its sign-in is refused `identity_provisional`, below it nothing is refused.
    #[test]
    fn provisional_sign_in_follows_the_reserved_names_limit() {
        assert_eq!(provisional_refusal(true), None);
        let r = provisional_refusal(false).expect("refused at the limit");
        assert_eq!(r.error, "access_denied");
        assert!(r.description.starts_with("identity_provisional"));
        let mut who = sigillr_account::LoggedIn {
            user_id: sigillr_model::UserId::from_registry("alice").unwrap(),
            key_fingerprint: sigillr_model::Fingerprint::of_spki(b"k"),
            cert_der_sha256: [0; 32],
            cert_not_after: time::OffsetDateTime::UNIX_EPOCH,
            proofing: sigillr_model::Proofing::SelfAsserted,
            auth_time: time::OffsetDateTime::UNIX_EPOCH,
            notices: vec![],
        };
        assert!(!is_provisional(&who));
        who.notices.push(sigillr_account::LoginNotice::Provisional {
            confirmable_at: time::OffsetDateTime::UNIX_EPOCH,
            expires_at: time::OffsetDateTime::UNIX_EPOCH,
        });
        assert!(is_provisional(&who));
    }

    use super::*;
    use crate::clients::{AuthMethod, ClientSource, ClientType};
    use crate::jws::Alg;

    fn client() -> Client {
        Client {
            client_id: ClientId("rp".into()),
            client_name: "RP".into(),
            client_type: ClientType::Public,
            auth_method: AuthMethod::None,
            redirect_uris: vec!["https://rp.example/cb".parse().unwrap()],
            jwks: None,
            tls_client_auth_subject_dn: None,
            id_token_alg: Alg::ES256,
            grant_types: vec![GrantType::AuthorizationCode],
            allowed_resources: vec![],
            source: ClientSource::Operator,
            backchannel_logout_uri: None,
            post_logout_redirect_uris: vec![],
            require_pushed_authorization_requests: false,
            dpop_exempt: false,
        }
    }

    fn params(extra: &[(&str, &str)]) -> RawParams {
        let mut p: RawParams = [
            ("client_id", "rp"),
            ("redirect_uri", "https://rp.example/cb"),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", "s1"),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        for (k, v) in extra {
            if v.is_empty() {
                p.remove(*k);
            } else {
                p.insert((*k).to_owned(), (*v).to_owned());
            }
        }
        p
    }

    fn refusal(r: Result<AuthorizeRequest, Invalid>) -> (&'static str, &'static str) {
        match r {
            Err(Invalid::Redirect { error, .. }) => (error.error, error.description),
            other => panic!("expected a redirect error, got {other:?}"),
        }
    }

    const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    /// FTR-009 R-2 support: a confidential client cannot bind its code to a DPoP key.
    #[test]
    fn validate_refuses_confidential_dpop_jkt() {
        let mut c = client();
        assert!(validate(&params(&[("dpop_jkt", JKT)]), &c).is_ok());
        c.client_type = ClientType::Confidential;
        c.auth_method = AuthMethod::SelfSignedTlsClientAuth;
        assert!(validate(&params(&[]), &c).is_ok());
        assert_eq!(
            refusal(validate(&params(&[("dpop_jkt", JKT)]), &c)),
            (
                "invalid_request",
                "a confidential client's tokens are bound to its certificate"
            )
        );
    }

    /// FTR-009 R-2 support: `dpop_jkt` must be an RFC 7638 SHA-256 thumbprint.
    #[test]
    fn validate_refuses_malformed_dpop_jkt() {
        let ok = validate(&params(&[("dpop_jkt", JKT)]), &client()).expect("a thumbprint");
        assert_eq!(ok.dpop_jkt.as_deref(), Some(JKT));
        let short = &JKT[..42];
        let long = format!("{JKT}A");
        let padded = format!("{short}=");
        let plus = format!("{short}+");
        for bad in [short, long.as_str(), padded.as_str(), plus.as_str()] {
            assert_eq!(
                refusal(validate(&params(&[("dpop_jkt", bad)]), &client())),
                ("invalid_request", "dpop_jkt is not a key thumbprint"),
                "{bad}"
            );
        }
    }

    fn redirect_error(r: Result<AuthorizeRequest, Invalid>) -> &'static str {
        match r {
            Err(Invalid::Redirect { error, state, .. }) => {
                assert_eq!(state.as_deref(), Some("s1"));
                error.error
            }
            other => panic!("expected a redirect error, got {other:?}"),
        }
    }

    #[test]
    fn a_good_request_validates_and_round_trips() {
        let req = validate(&params(&[("scope", "openid offline_access")]), &client()).unwrap();
        // No refresh_token grant: offline_access dropped.
        assert_eq!(req.scopes, BTreeSet::from([Scope::OpenId]));
        assert_eq!(AuthorizeRequest::from_json(&req.to_json()), Some(req));
    }

    #[test]
    fn pkce_and_scope_and_redirect_rules() {
        let c = client();
        assert_eq!(
            redirect_error(validate(&params(&[("code_challenge", "")]), &c)),
            "invalid_request"
        );
        assert_eq!(
            redirect_error(validate(&params(&[("code_challenge_method", "plain")]), &c)),
            "invalid_request"
        );
        assert_eq!(
            redirect_error(validate(&params(&[("scope", "openid profile email")]), &c)),
            "invalid_scope"
        );
        assert_eq!(
            redirect_error(validate(&params(&[("scope", "offline_access")]), &c)),
            "invalid_scope"
        );
        assert_eq!(
            redirect_error(validate(&params(&[("response_type", "token")]), &c)),
            "unsupported_response_type"
        );
        assert_eq!(
            redirect_error(validate(&params(&[("prompt", "none login")]), &c)),
            "invalid_request"
        );
        assert_eq!(
            redirect_error(validate(
                &params(&[("resource", "https://api.example/")]),
                &c
            )),
            "invalid_target"
        );
        assert_eq!(
            redirect_error(validate(
                &params(&[("claims", r#"{"id_token":{"email":null}}"#)]),
                &c
            )),
            "invalid_request"
        );
        assert_eq!(
            validate(&params(&[("redirect_uri", "https://evil.example/cb")]), &c),
            Err(Invalid::Early(EarlyError::BadRedirectUri))
        );
        assert_eq!(
            validate(&params(&[("redirect_uri", "")]), &c),
            Err(Invalid::Early(EarlyError::BadRedirectUri))
        );
        let otp = validate(
            &params(&[(
                "claims",
                r#"{"id_token":{"amr":{"essential":true,"values":["otp"]}}}"#,
            )]),
            &c,
        )
        .unwrap();
        assert!(otp.otp_requested);
    }

    /// DEF-046 R-1: scope values sigillr does not offer are ignored (OpenID Connect Core
    /// §3.1.2.1); only openid and offline_access are granted and no claim is added.
    #[test]
    fn authorize_ignores_scopes_not_offered() {
        let req = validate(&params(&[("scope", "openid email")]), &client()).expect("valid");
        assert_eq!(req.scopes, BTreeSet::from([Scope::OpenId]));
        assert_eq!(request_scope(&req), "openid");
        let req = validate(
            &params(&[("scope", "profile openid email address phone")]),
            &client(),
        )
        .expect("valid");
        assert_eq!(req.scopes, BTreeSet::from([Scope::OpenId]));
        let mut c = client();
        c.grant_types.push(GrantType::RefreshToken);
        let req = validate(&params(&[("scope", "openid email offline_access")]), &c)
            .expect("valid");
        assert_eq!(
            req.scopes,
            BTreeSet::from([Scope::OpenId, Scope::OfflineAccess])
        );
    }

    /// DEF-046 R-1: openid stays required, whatever else is asked for.
    #[test]
    fn authorize_without_openid_is_invalid_scope() {
        for scope in ["email", "profile email", "offline_access", ""] {
            assert_eq!(
                refusal(validate(&params(&[("scope", scope)]), &client())),
                ("invalid_scope", "the openid scope is required"),
                "{scope:?}"
            );
        }
    }

    #[test]
    fn acr_values_order() {
        let mut req = validate(&params(&[]), &client()).unwrap();
        assert!(acr_allows(&req, Acr::SelfAsserted));
        req.acr_values = vec![Acr::Verified];
        assert!(!acr_allows(&req, Acr::SelfAsserted));
        assert!(acr_allows(&req, Acr::Verified));
        req.acr_values = vec![Acr::SelfAsserted];
        assert!(acr_allows(&req, Acr::Verified));
    }
}

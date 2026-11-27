//! `GET/POST /signup`: register the presented certificate's key under a new user_id.

use askama::Template;
use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use http::StatusCode;
use serde::Deserialize;
use sigillr_account::{CheckedCert, Refusal, SignUp, SignUpError, register};
use sigillr_pki::fingerprint::short;

use crate::AppState;
use crate::auth::{CertSession, ocsp_staple, refusal_response, wants_json};
use crate::csrf;
use crate::pages::{page, presented, see_other, sends_json};

/// The form name the CSRF token is bound to.
const FORM: &str = "signup";

#[derive(Template)]
#[template(path = "signup.html")]
struct SignupPage {
    fingerprint: String,
    csrf: String,
    user_id: String,
    pseudonym: String,
    error: Option<String>,
}

/// The browser form.
#[derive(Debug, Deserialize)]
struct SignupForm {
    user_id: String,
    #[serde(default)]
    pseudonym: Option<String>,
    #[serde(default)]
    csrf: String,
}

/// The JSON body a command-line client sends.
#[derive(Debug, Deserialize)]
struct SignupJson {
    user_id: String,
    #[serde(default)]
    pseudonym: Option<String>,
}

/// What GET and POST share: the presented certificate, checked, and not bound yet.
enum Ready {
    Go(CertSession, Box<CheckedCert>),
    Done(Response),
}

async fn ready(st: &AppState, parts: &mut http::request::Parts) -> Ready {
    let json = wants_json(parts) || sends_json(parts);
    let session = match CertSession::from_request_parts(parts, st).await {
        Ok(s) => s,
        Err(mut r) => {
            r.json = json;
            return Ready::Done(r.into_response());
        }
    };
    let chain = presented(parts);
    let checked = match st
        .login
        .certificate(chain.as_deref(), ocsp_staple(parts).as_deref())
        .await
    {
        Ok(c) => c,
        Err(r) => return Ready::Done(refusal_response(&r, json)),
    };
    match st.account.index.key(&checked.cert.fingerprint).await {
        Ok((Some(_), _)) => Ready::Done(see_other("/me")),
        Ok((None, _)) => Ready::Go(session, Box::new(checked)),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: sign-up refused");
            Ready::Done(refusal_response(&Refusal::Unavailable, json))
        }
    }
}

fn form_page(
    st: &AppState,
    session: &CertSession,
    status: StatusCode,
    user_id: String,
    pseudonym: String,
    error: Option<String>,
) -> Response {
    let p = SignupPage {
        fingerprint: short(&session.key_fingerprint),
        csrf: csrf::issue(&st.csrf, session, FORM, st.clock.now()),
        user_id,
        pseudonym,
        error,
    };
    page(status, &p)
}

/// `GET /signup`: the form.
pub async fn show(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    match ready(&st, &mut parts).await {
        Ready::Done(r) => r,
        Ready::Go(session, _) => form_page(
            &st,
            &session,
            StatusCode::OK,
            String::new(),
            String::new(),
            None,
        ),
    }
}

/// `POST /signup`: the form (`application/x-www-form-urlencoded`, with its CSRF token) or a
/// JSON body (`{"user_id": …, "pseudonym": …}`). Success is `303` to `/me` for the form and
/// `201 {"user_id", "commit"}` for JSON.
pub async fn submit(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let (session, checked) = match ready(&st, &mut parts).await {
        Ready::Done(r) => return r,
        Ready::Go(s, c) => (s, *c),
    };
    let json = sends_json(&parts);
    let req = Request::from_parts(parts, body);
    let form = if json {
        match Json::<SignupJson>::from_request(req, &st).await {
            Ok(Json(b)) => SignUp {
                user_id: b.user_id,
                pseudonym: b.pseudonym,
            },
            Err(e) => return e.into_response(),
        }
    } else {
        let f = match Form::<SignupForm>::from_request(req, &st).await {
            Ok(Form(f)) => f,
            Err(e) => return e.into_response(),
        };
        if csrf::verify(&st.csrf, &session, FORM, &f.csrf, st.clock.now()).is_err() {
            return form_page(
                &st,
                &session,
                StatusCode::FORBIDDEN,
                f.user_id,
                f.pseudonym.unwrap_or_default(),
                Some("This form has expired. Please submit it again.".to_owned()),
            );
        }
        SignUp {
            user_id: f.user_id,
            pseudonym: f.pseudonym,
        }
    };
    let typed = form.clone();
    match register(&st.account, checked, form).await {
        Ok(done) if json => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "user_id": done.user_id.as_str(),
                "commit": done.commit.to_string(),
            })),
        )
            .into_response(),
        // FEAT-032: sign-up lands on the two-factor page.
        Ok(_) => see_other("/me/2fa"),
        Err(e) => refused(&st, &session, e, typed, json),
    }
}

fn refused(
    st: &AppState,
    session: &CertSession,
    e: SignUpError,
    typed: SignUp,
    json: bool,
) -> Response {
    let (status, code, message) = match &e {
        SignUpError::Refused(r) => return refusal_response(r, json),
        SignUpError::Store(err) => {
            tracing::warn!(error = %err, "registry write failed: sign-up refused");
            return refusal_response(&Refusal::Unavailable, json);
        }
        SignUpError::AlreadyBound { .. } if !json => return see_other("/me"),
        SignUpError::AlreadyBound { .. } => (
            StatusCode::CONFLICT,
            "already_registered",
            "This certificate's key is already registered.".to_owned(),
        ),
        SignUpError::UserIdTaken => (
            StatusCode::CONFLICT,
            "user_id_taken",
            "This user_id is taken.".to_owned(),
        ),
        SignUpError::Name(n) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            n.reason.code(),
            n.to_string(),
        ),
    };
    if json {
        (
            status,
            Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response()
    } else {
        form_page(
            st,
            session,
            status,
            typed.user_id,
            typed.pseudonym.unwrap_or_default(),
            Some(message),
        )
    }
}

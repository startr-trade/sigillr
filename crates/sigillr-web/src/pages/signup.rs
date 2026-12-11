//! `GET/POST /signup`: register the presented certificate's key under a new user_id.

use askama::Template;
use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use sigillr_account::orgs::OrgCodeRefusal;
use sigillr_account::{CheckedCert, Refusal, SignUp, SignUpError, SignUpProfile, register_with};
use sigillr_model::Kind;
use sigillr_pki::AnchorOrigin;
use sigillr_pki::fingerprint::short;
use sigillr_telemetry::RegistrationOutcome;
use utoipa::ToSchema;

use crate::AppState;
use crate::auth::{CertSession, ocsp_staple, refusal_response, wants_json};
use crate::csrf;
use crate::pages::notice::{self, NoticeRequiredBody, NoticeView};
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
    /// The full permanence notice and its checkbox (FEAT-037).
    notice: NoticeView,
    /// The certificate chains to a public root: the highlighted line above the notice (FTR-012).
    public_ca: bool,
    /// The appeal form for a refused name (FEAT-048).
    appeal: Option<&'static str>,
    /// The organisation choice is ticked (FEAT-046).
    organisation: bool,
    /// The invite code typed, shown again after a refusal (FEAT-046).
    org_code: String,
    /// The tags typed, comma-separated, shown again after a refusal (FEAT-047).
    tags: String,
}

/// Whether `checked` chains to a public root (FTR-012 R-4).
fn public_ca(checked: &CheckedCert) -> bool {
    checked
        .issuer
        .as_ref()
        .is_some_and(|i| i.origin == AnchorOrigin::Public)
}

/// The browser form.
#[derive(Debug, Deserialize)]
struct SignupForm {
    user_id: String,
    #[serde(default)]
    pseudonym: Option<String>,
    #[serde(default)]
    csrf: String,
    /// The permanence notice checkbox and the notice shown (FEAT-037).
    #[serde(default)]
    notice_ack: Option<String>,
    #[serde(default)]
    notice_version: Option<u32>,
    #[serde(default)]
    notice_sha256: Option<String>,
    /// `person` (the default) or `organisation` (FEAT-046).
    #[serde(default)]
    kind: Option<String>,
    /// The invite code an organisation registers with (FEAT-046).
    #[serde(default)]
    org_code: Option<String>,
    /// The tags, comma-separated (FEAT-047).
    #[serde(default)]
    tags: Option<String>,
}

/// The JSON body a command-line client sends.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SignupJson {
    /// The pseudonymous user_id to register; never an email address.
    user_id: String,
    /// An optional display pseudonym, checked like the user_id.
    #[serde(default)]
    pseudonym: Option<String>,
    /// The version of the permanence notice the person acknowledged
    /// (`GET /notice/permanence`); required with `notice_sha256`.
    #[serde(default)]
    notice_version: Option<u32>,
    /// The `sha256` of the acknowledged notice's text, from `GET /notice/permanence`.
    #[serde(default)]
    notice_sha256: Option<String>,
    /// `person` (the default) or `organisation`; anything else is `422 invalid_kind`.
    #[serde(default)]
    kind: Option<String>,
    /// The invite code an organisation registers with, issued by an active identity; required
    /// for an organisation (`422 org_code_required`), ignored for a person. An unknown, used or
    /// expired code is `422 org_code_invalid`. Never published.
    #[serde(default)]
    org_code: Option<String>,
    /// Optional tags, one per entry: interests, `lang:` and a language code, `geo:` and a
    /// country code. Public and permanent; a refused tag is `422 invalid_tags` with every
    /// error in `errors`, and nothing is published.
    #[serde(default)]
    tags: Vec<String>,
}

/// The `422` body of a sign-up whose tags are refused (FEAT-047).
#[derive(Debug, Serialize, ToSchema)]
pub struct TagsRefusedBody {
    /// `invalid_tags`.
    error: String,
    /// Every error, in one sentence each, joined.
    message: String,
    /// Every error, one per entry.
    errors: Vec<String>,
}

/// The tags of the form's comma-separated field: split on commas, blank entries dropped.
fn form_tags(text: Option<&str>) -> Vec<String> {
    text.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The kind a form or body names: `None` for a word other than the two.
fn kind_of(word: Option<&str>) -> Option<Kind> {
    match word.map(str::trim) {
        None | Some("") | Some("person") => Some(Kind::Person),
        Some("organisation") => Some(Kind::Organisation),
        Some(_) => None,
    }
}

/// `422 invalid_kind`: the kind is neither `person` nor `organisation`.
fn invalid_kind() -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(serde_json::json!({
            "error": "invalid_kind",
            "message": "The kind must be person or organisation.",
        })),
    )
        .into_response()
}

/// The `201` body of a JSON sign-up.
#[derive(Debug, Serialize, ToSchema)]
pub struct SignupDone {
    /// The registered user_id.
    user_id: String,
    /// The registry commit that recorded the registration.
    commit: String,
}

/// The error body of a refused JSON sign-up or ticket route.
#[derive(Debug, Serialize, ToSchema)]
pub struct ErrorBody {
    /// A stable machine-readable code, such as `user_id_taken`.
    error: String,
    /// A human-readable explanation (absent for certificate refusals).
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    /// The presented key's status, for certificate refusals.
    #[serde(skip_serializing_if = "Option::is_none")]
    key_status: Option<String>,
}

/// The `422` body of a refused JSON sign-up: a refused name ([`ErrorBody`]) or the notice to
/// acknowledge ([`NoticeRequiredBody`], FEAT-037).
#[derive(Debug, Serialize, ToSchema)]
#[serde(untagged)]
pub enum SignupRefused {
    /// The user_id or pseudonym is refused.
    Name(ErrorBody),
    /// The current permanence notice was not acknowledged.
    Notice(NoticeRequiredBody),
    /// A tag is refused (FEAT-047).
    Tags(TagsRefusedBody),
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
        // A JSON sign-up gets the contract's 409; a browser and every GET go to `/me`.
        Ok((Some(_), _)) if json && parts.method == http::Method::POST => {
            Ready::Done(already_registered())
        }
        Ok((Some(_), _)) => Ready::Done(see_other("/me")),
        Ok((None, _)) => Ready::Go(session, Box::new(checked)),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: sign-up refused");
            Ready::Done(refusal_response(&Refusal::Unavailable, json))
        }
    }
}

/// `409 already_registered`: the presented certificate's key is already bound.
fn already_registered() -> Response {
    (
        StatusCode::CONFLICT,
        Json(serde_json::json!({
            "error": "already_registered",
            "message": "This certificate's key is already registered.",
        })),
    )
        .into_response()
}

/// How the form shows the notice: highlighted (after a refused publish), and with the public-CA
/// line (FTR-012).
#[derive(Debug, Clone, Copy)]
struct Shown {
    highlight: bool,
    public_ca: bool,
}

fn form_page(
    st: &AppState,
    session: &CertSession,
    status: StatusCode,
    user_id: String,
    pseudonym: String,
    error: Option<String>,
    shown: Shown,
) -> Response {
    form_page_with(
        st,
        session,
        status,
        Typed {
            user_id,
            pseudonym,
            profile: SignUpProfile::default(),
        },
        error,
        shown,
        None,
    )
}

/// What the person typed, shown again on the form.
struct Typed {
    user_id: String,
    pseudonym: String,
    profile: SignUpProfile,
}

/// The appeal form for a refused name, unless its rule is one no appeal overrides (FEAT-048).
fn appeal_link(n: &sigillr_model::names::Refusal) -> Option<&'static str> {
    use sigillr_model::names::Field;
    if !n.reason.is_allowable() {
        return None;
    }
    Some(match n.field {
        Field::UserId => "/appeal?kind=user_id",
        Field::Pseudonym => "/appeal?kind=pseudonym",
    })
}

fn form_page_with(
    st: &AppState,
    session: &CertSession,
    status: StatusCode,
    typed: Typed,
    error: Option<String>,
    shown: Shown,
    appeal: Option<&'static str>,
) -> Response {
    let p = SignupPage {
        appeal,
        fingerprint: short(&session.key_fingerprint),
        csrf: csrf::issue(&st.csrf, session, FORM, st.clock.now()),
        user_id: typed.user_id,
        pseudonym: typed.pseudonym,
        organisation: typed.profile.kind == Kind::Organisation,
        org_code: typed.profile.org_code.unwrap_or_default(),
        tags: typed.profile.tags.join(", "),
        error,
        notice: NoticeView::current(shown.highlight),
        public_ca: shown.public_ca,
    };
    page(status, &p)
}

/// `GET /signup`: the form.
pub async fn show(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, _) = req.into_parts();
    match ready(&st, &mut parts).await {
        Ready::Done(r) => r,
        Ready::Go(session, checked) => form_page(
            &st,
            &session,
            StatusCode::OK,
            String::new(),
            String::new(),
            None,
            Shown {
                highlight: false,
                public_ca: public_ca(&checked),
            },
        ),
    }
}

/// `POST /signup`: the form (`application/x-www-form-urlencoded`, with its CSRF token) or a
/// JSON body (`{"user_id": …, "pseudonym": …, "notice_version": …, "notice_sha256": …,
/// "kind": …, "org_code": …}`); an organisation needs an invite code (FEAT-046).
/// Either must carry the acknowledgement of the current permanence notice (FEAT-037), else
/// `422`: the form re-rendered with the notice highlighted, or `{"error": "notice_required"}`.
/// Success is `303` to `/me/2fa` for the form and `201 {"user_id", "commit"}` for JSON.
#[utoipa::path(
    post,
    path = "/signup",
    tag = "registration",
    operation_id = "sign_up",
    request_body(content = SignupJson, content_type = "application/json"),
    responses(
        (status = 201, description = "Registered: the key of the presented certificate is bound to the user_id", body = SignupDone),
        (status = 403, description = "The certificate is not acceptable (`no_client_certificate`, `certificate_expired`, ...)", body = ErrorBody),
        (status = 409, description = "`already_registered` or `user_id_taken`", body = ErrorBody),
        (status = 422, description = "The user_id or pseudonym is refused (the reason is the code), or `notice_required`: the current permanence notice was not acknowledged (`notice_version` and `notice_sha256` missing or not those of `GET /notice/permanence`), or `invalid_kind`, or `invalid_tags` (every error in `errors`), or for an organisation `org_code_required` or `org_code_invalid`; nothing is published", body = SignupRefused),
        (status = 503, description = "The registry or index is unavailable", body = ErrorBody)
    )
)]
pub async fn submit(State(st): State<AppState>, req: Request) -> Response {
    let (mut parts, body) = req.into_parts();
    let (session, checked) = match ready(&st, &mut parts).await {
        Ready::Done(r) => return r,
        Ready::Go(s, c) => (s, *c),
    };
    let from_public_ca = public_ca(&checked);
    let json = sends_json(&parts);
    let req = Request::from_parts(parts, body);
    let (form, profile) = if json {
        match Json::<SignupJson>::from_request(req, &st).await {
            Ok(Json(b)) => {
                let Some(kind) = kind_of(b.kind.as_deref()) else {
                    return invalid_kind();
                };
                (
                    SignUp {
                        notice: match (b.notice_version, b.notice_sha256) {
                            (Some(version), Some(sha256)) => {
                                Some(sigillr_account::NoticeAck { version, sha256 })
                            }
                            _ => None,
                        },
                        user_id: b.user_id,
                        pseudonym: b.pseudonym,
                    },
                    SignUpProfile {
                        kind,
                        org_code: b.org_code,
                        tags: b.tags,
                    },
                )
            }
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
                Shown {
                    highlight: false,
                    public_ca: from_public_ca,
                },
            );
        }
        // A browser form offers only the two kinds; anything else reads as a person.
        let kind = kind_of(f.kind.as_deref()).unwrap_or(Kind::Person);
        (
            SignUp {
                notice: notice::form_ack(
                    f.notice_ack.as_deref(),
                    f.notice_version,
                    f.notice_sha256.as_deref(),
                ),
                user_id: f.user_id,
                pseudonym: f.pseudonym,
            },
            SignUpProfile {
                kind,
                org_code: f.org_code,
                tags: form_tags(f.tags.as_deref()),
            },
        )
    };
    let typed = Typed {
        user_id: form.user_id.clone(),
        pseudonym: form.pseudonym.clone().unwrap_or_default(),
        profile: profile.clone(),
    };
    let result = register_with(&st.account, checked, form, profile).await;
    // Accepted after the commit; refused at the decision point (a name, a taken user_id or a
    // bound key), not for a certificate problem or a store failure.
    match &result {
        Ok(_) => st.metrics.registration(RegistrationOutcome::Accepted),
        Err(
            SignUpError::Name(_)
            | SignUpError::UserIdTaken
            | SignUpError::AlreadyBound { .. }
            | SignUpError::KeyHeld,
        ) => st.metrics.registration(RegistrationOutcome::Refused),
        Err(_) => {}
    }
    match result {
        Ok(done) if json => (
            StatusCode::CREATED,
            // FTR-022: held provisional; nothing is committed until a later login or a second
            // key publishes it.
            Json(serde_json::json!({
                "user_id": done.user_id.as_str(),
                "status": "provisional",
                "confirmable_at": sigillr_model::format::rfc3339(done.confirmable_at).unwrap_or_default(),
                "expires_at": sigillr_model::format::rfc3339(done.expires_at).unwrap_or_default(),
            })),
        )
            .into_response(),
        // FEAT-032: sign-up lands on the two-factor page.
        Ok(_) => see_other("/me/2fa"),
        Err(e) => refused(&st, &session, e, typed, json, from_public_ca),
    }
}

/// One message naming every refused tag; nothing was published.
fn tags_message(errors: &[String]) -> String {
    format!(
        "Nothing was published. These tags are refused: {}.",
        errors.join("; ")
    )
}

fn refused(
    st: &AppState,
    session: &CertSession,
    e: SignUpError,
    typed: Typed,
    json: bool,
    public_ca: bool,
) -> Response {
    let (status, code, message) = match &e {
        SignUpError::Refused(r) => return refusal_response(r, json),
        SignUpError::Store(err) => {
            tracing::warn!(error = %err, "registry write failed: sign-up refused");
            return refusal_response(&Refusal::Unavailable, json);
        }
        SignUpError::NoticeRequired(_) if json => return notice::required_json(),
        SignUpError::NoticeRequired(_) => {
            return form_page_with(
                st,
                session,
                StatusCode::UNPROCESSABLE_ENTITY,
                typed,
                Some(
                    "Nothing was published. Read the notice and tick the box to acknowledge it."
                        .to_owned(),
                ),
                Shown {
                    highlight: true,
                    public_ca,
                },
                None,
            );
        }
        SignUpError::OrgCode(OrgCodeRefusal::Unavailable) => {
            return refusal_response(&Refusal::Unavailable, json);
        }
        SignUpError::OrgCode(OrgCodeRefusal::Required) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "org_code_required",
            "An organisation registers with an invite code from an existing identity.".to_owned(),
        ),
        SignUpError::OrgCode(OrgCodeRefusal::Invalid) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            "org_code_invalid",
            "This invite code cannot be used. Ask for a new one.".to_owned(),
        ),
        SignUpError::Tags(errors) if json => {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({
                    "error": "invalid_tags",
                    "message": tags_message(&errors),
                    "errors": errors,
                })),
            )
                .into_response();
        }
        SignUpError::Tags(errors) => {
            let errors: Vec<String> = errors.iter().map(ToString::to_string).collect();
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid_tags",
                tags_message(&errors),
            )
        }
        SignUpError::AlreadyBound { .. } | SignUpError::KeyHeld if !json => {
            return see_other("/me");
        }
        SignUpError::AlreadyBound { .. } | SignUpError::KeyHeld => return already_registered(),
        SignUpError::Full => (
            StatusCode::SERVICE_UNAVAILABLE,
            "signups_full",
            "Too many registrations are waiting to be confirmed. Nothing was stored; try again later."
                .to_owned(),
        ),
        SignUpError::UserIdTaken => (
            StatusCode::CONFLICT,
            "user_id_taken",
            "This User ID is taken.".to_owned(),
        ),
        SignUpError::Name(n) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            n.reason.code(),
            n.to_string(),
        ),
    };
    let appeal = match &e {
        SignUpError::Name(n) => appeal_link(n),
        _ => None,
    };
    if json {
        (
            status,
            Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response()
    } else {
        form_page_with(
            st,
            session,
            status,
            typed,
            Some(message),
            Shown {
                highlight: false,
                public_ca,
            },
            appeal,
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn page() -> SignupPage {
        SignupPage {
            fingerprint: "ab12".to_owned(),
            csrf: "t".to_owned(),
            user_id: String::new(),
            pseudonym: String::new(),
            error: None,
            notice: NoticeView::current(false),
            public_ca: true,
            appeal: None,
            organisation: false,
            org_code: String::new(),
            tags: String::new(),
        }
    }

    /// The page rendered outside a request: no operator values.
    pub(crate) fn rendered() -> String {
        page().render().unwrap()
    }

    /// The page rendered as a request of an instance run by `operator` renders it.
    pub(crate) fn rendered_with(operator: &crate::operator::OperatorInfo) -> String {
        crate::pages::render_with(&page(), operator).unwrap()
    }

    /// FTR-037 R-3: the configured operator links are beside the register button, and only
    /// those that are set.
    #[test]
    fn signup_shows_configured_operator_links() {
        use crate::operator::{Contact, OperatorInfo};
        let none = rendered_with(&OperatorInfo::default());
        let beside = |html: &str| {
            let at = html.find("Register</button>").expect("the button");
            let end = html.find("</form>").expect("the form end");
            html[at..end].to_owned()
        };
        let none = beside(&none);
        assert!(none.contains(r#"href="/keeps">What this instance keeps</a>"#));
        for absent in [">Privacy</a>", ">Terms</a>", ">Report abuse</a>"] {
            assert!(!none.contains(absent), "{absent}");
        }
        let op = OperatorInfo {
            name: Some("Example Operator".into()),
            url: url::Url::parse("https://operator.example.org").ok(),
            privacy_url: url::Url::parse("https://operator.example.org/privacy").ok(),
            terms_url: url::Url::parse("https://operator.example.org/terms").ok(),
            abuse: Contact::parse("mailto:report-abuse@startr.trade").ok(),
            ..OperatorInfo::default()
        };
        let set = beside(&rendered_with(&op));
        for want in [
            r#"href="https://operator.example.org/">Example Operator</a>"#,
            r#"href="https://operator.example.org/privacy">Privacy</a>"#,
            r#"href="https://operator.example.org/terms">Terms</a>"#,
            r#"href="mailto:report-abuse@startr.trade">Report abuse</a>"#,
        ] {
            assert!(set.contains(want), "{want}");
        }
    }

    /// FTR-020 R-1: the notice is its paragraphs, shown once (no short line), below the fields
    /// and with its checkbox directly over the button.
    #[test]
    fn signup_notice_is_paragraphs_and_not_repeated() {
        let html = rendered();
        let notice =
            &html[html.find("<strong>").unwrap()..html.find("name=\"notice_ack\"").unwrap()];
        let paragraphs = sigillr_account::notice::CURRENT
            .text
            .trim()
            .split("\n\n")
            .count();
        assert_eq!(notice.matches("</p>").count(), paragraphs, "{notice}");
        assert!(!html.contains(sigillr_account::notice::CURRENT.line.trim()));
        let field = html.find("name=\"user_id\"").unwrap();
        let pseudonym = html.find("name=\"pseudonym\"").unwrap();
        let ack = html.find("name=\"notice_ack\"").unwrap();
        let submit = html.find("type=\"submit\"").unwrap();
        assert!(
            field < pseudonym && pseudonym < ack && ack < submit,
            "{html}"
        );
        assert!(html.find("data-public-ca").unwrap() < field);
    }
}

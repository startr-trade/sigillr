//! The public profile (FEAT-039), for a logged-in person:
//! - `GET /me/profile`: the form, prefilled from the registry's head (never the index): the
//!   pseudonym, interests as one comma-separated field, languages and countries chosen from
//!   their lists, the permanence line and, until it is acknowledged, the full notice;
//! - `POST /me/profile`: saves it in one commit, after the checks; an interest that names a
//!   place is kept only once the person ticks `places_ok`;
//! - `GET /me/profile/retire` and `POST /me/profile/retire`: retire the profile for good, after
//!   the word `retire` is typed.
//!
//! Pages only, no JSON route. Nothing of the values is logged.

use askama::Template;
use axum::body::Bytes;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use percent_encoding::percent_decode_str;
use sigillr_account::profile::{
    self, CurrentProfile, Profile, ProfileError, ProfileState, geography_list, language_list,
    split_tags,
};
use sigillr_account::{LoggedIn, Refusal};

use crate::AppState;
use crate::auth::{RefusalPage, refusal_response};
use crate::csrf;
use crate::pages::keys::session_of;
use crate::pages::notice::{self, NoticeView};
use crate::pages::recover::RecoveryNotice;
use crate::pages::{page, see_other};

/// The edit form.
const FORM_EDIT: &str = "profile_edit";
/// The retire form.
const FORM_RETIRE: &str = "profile_retire";

/// One language or country of the form's lists.
pub(crate) struct Choice {
    pub(crate) code: &'static str,
    pub(crate) name: &'static str,
    pub(crate) checked: bool,
}

#[derive(Template)]
#[template(path = "profile.html")]
struct ProfilePage {
    csrf: String,
    basis: String,
    pseudonym: String,
    interests: String,
    languages: Vec<Choice>,
    countries: Vec<Choice>,
    errors: Vec<String>,
    /// The place-name tags the save is waiting for the person to confirm.
    places: Vec<String>,
    conflict: bool,
    /// The day the profile was retired: no form then.
    retired: Option<String>,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    recovery: Option<RecoveryNotice>,
    /// When the identity is listed in the directory (FTR-031); `None` on a retired profile.
    listed_line: Option<String>,
}

#[derive(Template)]
#[template(path = "profile_retire.html")]
struct RetirePage {
    csrf: String,
    basis: String,
    error: Option<&'static str>,
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    recovery: Option<RecoveryNotice>,
}

/// The submitted fields, in order; `languages` and `countries` repeat.
struct Fields(Vec<(String, String)>);

impl Fields {
    fn parse(body: &[u8]) -> Fields {
        let text = String::from_utf8_lossy(body);
        let decode = |s: &str| {
            percent_decode_str(&s.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned()
        };
        Fields(
            text.split('&')
                .filter(|p| !p.is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    (decode(k), decode(v))
                })
                .collect(),
        )
    }

    fn one(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    fn text(&self, name: &str) -> String {
        self.one(name).unwrap_or_default().to_owned()
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
            .collect()
    }

    fn ack(&self) -> Option<sigillr_account::NoticeAck> {
        notice::form_ack(
            self.one("notice_ack"),
            self.one("notice_version").and_then(|v| v.parse().ok()),
            self.one("notice_sha256"),
        )
    }
}

fn message(status: StatusCode, title: &str, reason: &str, next: &str) -> Response {
    page(
        status,
        &RefusalPage {
            title,
            reason,
            next,
            link: Some(("/me", "Back to your account")),
        },
    )
}

fn form_expired() -> Response {
    message(
        StatusCode::FORBIDDEN,
        "Form expired",
        "This form has expired.",
        "Go back, reload the page and submit it again.",
    )
}

fn retired_refused() -> Response {
    message(
        StatusCode::CONFLICT,
        "Profile retired",
        "Your profile is retired and cannot be changed.",
        "Nothing was published.",
    )
}

fn choices(
    list: &'static [(&'static str, &'static str)],
    selected: &[String],
    fold: fn(&str) -> String,
) -> Vec<Choice> {
    list.iter()
        .map(|(code, name)| Choice {
            code,
            name,
            checked: selected.iter().any(|s| fold(s) == *code),
        })
        .collect()
}

fn lower(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

fn upper(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

/// The form's input, as shown again.
struct Input {
    pseudonym: String,
    interests: String,
    languages: Vec<String>,
    countries: Vec<String>,
}

impl Input {
    fn of_current(c: &CurrentProfile) -> Input {
        let (interests, languages, countries) = split_tags(&c.tags);
        Input {
            pseudonym: c
                .pseudonym
                .as_ref()
                .map(|p| p.as_str().to_owned())
                .unwrap_or_default(),
            interests: interests.join(", "),
            languages,
            countries: countries.iter().map(|g| g.as_str().to_owned()).collect(),
        }
    }

    fn of_form(f: &Fields) -> Input {
        Input {
            pseudonym: f.text("pseudonym"),
            interests: f.text("interests"),
            languages: f.all("languages"),
            countries: f.all("countries"),
        }
    }

    fn interests(&self) -> Vec<String> {
        self.interests
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect()
    }
}

struct Shown {
    status: StatusCode,
    basis: String,
    input: Input,
    errors: Vec<String>,
    places: Vec<String>,
    conflict: bool,
    highlight: bool,
}

async fn show_form(st: &AppState, who: &LoggedIn, s: Shown) -> Response {
    let notice = (s.highlight || notice::needed(st, &who.user_id).await)
        .then(|| NoticeView::current(s.highlight));
    page(
        s.status,
        &ProfilePage {
            csrf: csrf::issue(&st.csrf, &session_of(who), FORM_EDIT, st.clock.now()),
            basis: s.basis,
            pseudonym: s.input.pseudonym,
            interests: s.input.interests,
            languages: choices(language_list(), &s.input.languages, lower),
            countries: choices(geography_list(), &s.input.countries, upper),
            errors: s.errors,
            places: s.places,
            conflict: s.conflict,
            retired: None,
            notice,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(st, who),
            listed_line: listed_line(st, who).await,
        },
    )
}

fn common_error(e: &ProfileError) -> Response {
    match e {
        ProfileError::Retired => retired_refused(),
        ProfileError::NotUsable => refusal_response(&Refusal::IdentityNotActive, false),
        other => {
            tracing::warn!(error = %other, "registry failed: profile not changed");
            refusal_response(&Refusal::Unavailable, false)
        }
    }
}

/// "Listed in the directory from <date>" while the identity is on probation, else "Listed in the
/// directory." (FTR-031).
async fn listed_line(st: &AppState, who: &LoggedIn) -> Option<String> {
    let cur = profile::current(&st.account, &who.user_id).await.ok()?;
    let from = sigillr_api::directory::listed_from(cur.created, st.directory_probation);
    Some(if from > st.clock.now() {
        format!("Listed in the directory from {}", day(from))
    } else {
        "Listed in the directory.".to_owned()
    })
}

fn day(t: time::OffsetDateTime) -> String {
    crate::public::view::day(t)
}

/// `GET /me/profile`.
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    let cur = match profile::current(&st.account, &who.user_id).await {
        Ok(c) => c,
        Err(e) => return common_error(&e),
    };
    if let ProfileState::Retired { at } = cur.state {
        return page(
            StatusCode::OK,
            &ProfilePage {
                csrf: String::new(),
                basis: String::new(),
                pseudonym: String::new(),
                interests: String::new(),
                languages: Vec::new(),
                countries: Vec::new(),
                errors: Vec::new(),
                places: Vec::new(),
                conflict: false,
                retired: Some(day(at)),
                notice: None,
                permanence_line: notice::line(),
                recovery: crate::pages::recover::notice(&st, &who),
                listed_line: None,
            },
        );
    }
    let basis = profile::basis(cur.pseudonym.as_ref(), &cur.tags);
    show_form(
        &st,
        &who,
        Shown {
            status: StatusCode::OK,
            basis,
            input: Input::of_current(&cur),
            errors: Vec::new(),
            places: Vec::new(),
            conflict: false,
            highlight: false,
        },
    )
    .await
}

/// `POST /me/profile`.
pub async fn submit(State(st): State<AppState>, who: LoggedIn, body: Bytes) -> Response {
    let f = Fields::parse(&body);
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_EDIT,
        f.one("csrf").unwrap_or_default(),
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let input = Input::of_form(&f);
    let basis = f.text("basis");
    let parsed: Result<Profile, Vec<ProfileError>> = profile::parse_profile(
        &input.pseudonym,
        &input.interests(),
        &input.languages,
        &input.countries,
    );
    let new = match parsed {
        Ok(p) => p,
        Err(errors) => {
            let errors = errors.iter().map(ToString::to_string).collect();
            return show_form(
                &st,
                &who,
                Shown {
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                    basis,
                    input,
                    errors,
                    places: Vec::new(),
                    conflict: false,
                    highlight: false,
                },
            )
            .await;
        }
    };
    let ack = f.ack();
    let places_ok = f.one("places_ok").is_some();
    match profile::edit(&st.account, &who, &basis, &new, places_ok, ack.as_ref()).await {
        Ok(_) => see_other("/me"),
        Err(ProfileError::PlaceNames(places)) => {
            show_form(
                &st,
                &who,
                Shown {
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                    basis,
                    input,
                    errors: Vec::new(),
                    places,
                    conflict: false,
                    highlight: false,
                },
            )
            .await
        }
        Err(ProfileError::Notice(_)) => {
            show_form(
                &st,
                &who,
                Shown {
                    status: StatusCode::UNPROCESSABLE_ENTITY,
                    basis,
                    input,
                    errors: Vec::new(),
                    places: Vec::new(),
                    conflict: false,
                    highlight: true,
                },
            )
            .await
        }
        Err(ProfileError::Conflict) => {
            let basis = match profile::current(&st.account, &who.user_id).await {
                Ok(c) => profile::basis(c.pseudonym.as_ref(), &c.tags),
                Err(e) => return common_error(&e),
            };
            show_form(
                &st,
                &who,
                Shown {
                    status: StatusCode::CONFLICT,
                    basis,
                    input,
                    errors: Vec::new(),
                    places: Vec::new(),
                    conflict: true,
                    highlight: false,
                },
            )
            .await
        }
        Err(e) => common_error(&e),
    }
}

async fn show_retire(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    basis: String,
    error: Option<&'static str>,
    highlight: bool,
) -> Response {
    let notice = (highlight || notice::needed(st, &who.user_id).await)
        .then(|| NoticeView::current(highlight));
    page(
        status,
        &RetirePage {
            csrf: csrf::issue(&st.csrf, &session_of(who), FORM_RETIRE, st.clock.now()),
            basis,
            error,
            notice,
            permanence_line: notice::line(),
            recovery: crate::pages::recover::notice(st, who),
        },
    )
}

/// `GET /me/profile/retire`.
pub async fn retire_form(State(st): State<AppState>, who: LoggedIn) -> Response {
    let cur = match profile::current(&st.account, &who.user_id).await {
        Ok(c) => c,
        Err(e) => return common_error(&e),
    };
    if matches!(cur.state, ProfileState::Retired { .. }) {
        return see_other("/me/profile");
    }
    let basis = profile::basis(cur.pseudonym.as_ref(), &cur.tags);
    show_retire(&st, &who, StatusCode::OK, basis, None, false).await
}

/// `POST /me/profile/retire`.
pub async fn retire_submit(State(st): State<AppState>, who: LoggedIn, body: Bytes) -> Response {
    let f = Fields::parse(&body);
    if csrf::verify(
        &st.csrf,
        &session_of(&who),
        FORM_RETIRE,
        f.one("csrf").unwrap_or_default(),
        st.clock.now(),
    )
    .is_err()
    {
        return form_expired();
    }
    let basis = f.text("basis");
    if f.text("confirm").trim().to_lowercase() != "retire" {
        let status = StatusCode::UNPROCESSABLE_ENTITY;
        return show_retire(
            &st,
            &who,
            status,
            basis,
            Some("Type retire to confirm."),
            false,
        )
        .await;
    }
    let ack = f.ack();
    match profile::retire(&st.account, &who, &basis, ack.as_ref()).await {
        Ok(_) => see_other("/me"),
        Err(ProfileError::Notice(_)) => {
            let status = StatusCode::UNPROCESSABLE_ENTITY;
            show_retire(&st, &who, status, basis, None, true).await
        }
        Err(ProfileError::Conflict) => message(
            StatusCode::CONFLICT,
            "Profile changed",
            "Your profile changed meanwhile.",
            "Nothing was published. Open the retire page again and confirm.",
        ),
        Err(e) => common_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_decode_repeats_and_escapes() {
        let f = Fields::parse(
            b"pseudonym=Quiet+Heron&languages=en&languages=hi&interests=c%2B%2B%2C+rust",
        );
        assert_eq!(f.text("pseudonym"), "Quiet Heron");
        assert_eq!(f.all("languages"), ["en", "hi"]);
        assert_eq!(f.text("interests"), "c++, rust");
        assert_eq!(f.one("places_ok"), None);
    }
}

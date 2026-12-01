//! `GET /me`: the logged-in identity, its keys, claimed key tickets to confirm, and any login
//! notice.

use askama::Template;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use sigillr_account::key_revocation::{REASON_USER, key_status};
use sigillr_account::{LoggedIn, LoginNotice, Refusal};
use sigillr_model::{EffectiveKeyStatus, Issuer, KeyStatus};
use sigillr_pki::fingerprint::short;
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::refusal_response;
use crate::csrf;
use crate::pages::dashboard::{self, DashboardInputs, Tile};
use crate::pages::keys::{FORM_CONFIRM, FORM_OPEN, session_of};
use crate::pages::notice::{self, NoticeView};
use crate::pages::page;

/// One key as `/me` lists it.
pub(crate) struct KeyRow {
    pub(crate) fingerprint: String,
    /// The full fingerprint, shown on request and copied whole (FTR-020).
    pub(crate) full: String,
    pub(crate) kind: String,
    pub(crate) not_before: String,
    pub(crate) not_after: String,
    pub(crate) status: &'static str,
    pub(crate) this_one: bool,
    /// The revoke page, unless the key is revoked (FEAT-030).
    pub(crate) revoke_href: Option<String>,
    /// The mark-as-compromised page, when the key is revoked as no longer used (FEAT-030).
    pub(crate) mark_href: Option<String>,
}

/// A claimed key ticket waiting for this identity's confirmation.
pub(crate) struct ClaimRow {
    pub(crate) ticket: String,
    pub(crate) fingerprint: String,
}

#[derive(Template)]
#[template(path = "me.html")]
struct MePage {
    user_id: String,
    pseudonym: Option<String>,
    keys: Vec<KeyRow>,
    claims: Vec<ClaimRow>,
    open_csrf: String,
    confirm_csrf: String,
    /// The "At a glance" tiles, attention first (FTR-027); the two-factor tile offers
    /// enrolment (FEAT-032).
    tiles: Vec<Tile>,
    /// The pending-recovery banner (FEAT-033).
    recovery: Option<crate::pages::recover::RecoveryNotice>,
    /// The pending-disable banner (FEAT-036).
    disable: Option<crate::pages::disable::DisableNotice>,
    /// The renewal notice (FTR-011): the presented certificate's new end of validity.
    renewal: Option<String>,
    /// The full permanence notice in each confirm form, while this identity has not
    /// acknowledged the current version (FEAT-037).
    notice: Option<NoticeView>,
    permanence_line: &'static str,
    /// The identity's public page (FTR-019): how others see it.
    public_page: String,
    /// The identity is an organisation: `/me` links to its members (FEAT-046).
    is_organisation: bool,
}

/// The word `/me` and `GET /v1/me/keys` show for a key's status (FEAT-030).
pub(crate) fn status_word(s: EffectiveKeyStatus) -> &'static str {
    match s {
        EffectiveKeyStatus::Active => "active",
        EffectiveKeyStatus::Revoked => "revoked",
        EffectiveKeyStatus::Expired => "expired",
        EffectiveKeyStatus::NotYetValid => "not yet valid",
        EffectiveKeyStatus::Lapsed => "lapsed",
    }
}

fn day(t: OffsetDateTime) -> String {
    t.format(format_description!("[year]-[month]-[day]"))
        .unwrap_or_default()
}

/// `GET /me`.
pub async fn show(State(st): State<AppState>, who: LoggedIn) -> Response {
    render(&st, &who, StatusCode::OK, false).await
}

/// `/me` with `status`; `highlight` marks the permanence notice after a refused confirmation
/// (FEAT-037), and always shows it.
pub(crate) async fn render(
    st: &AppState,
    who: &LoggedIn,
    status: StatusCode,
    highlight: bool,
) -> Response {
    let answer = match st.account.index.identity(&who.user_id).await {
        Ok((Some(a), _)) => a,
        Ok((None, _)) => return refusal_response(&Refusal::NotBound, false),
        Err(e) => {
            tracing::warn!(error = %e, "index unavailable: /me refused");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    let now = st.clock.now();
    let claims = match st
        .account
        .private
        .key_tickets()
        .claimed_for(&who.user_id, now)
        .await
    {
        Ok(t) => t
            .into_iter()
            .filter_map(|t| {
                Some(ClaimRow {
                    ticket: t.id.to_string(),
                    fingerprint: short(&t.claimed_fp?),
                })
            })
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "private store unavailable: /me refused");
            return refusal_response(&Refusal::Unavailable, false);
        }
    };
    // FTR-027: only the count of live grants is kept, for the services tile
    let live_grants = match st
        .account
        .private
        .grants()
        .list_for_user(&who.user_id)
        .await
    {
        Ok(grants) => Some(grants.iter().filter(|g| g.is_live(now)).count()),
        Err(e) => {
            tracing::warn!(error = %e, "private store unavailable: /me services tile");
            None
        }
    };
    let tiles = dashboard::build(&DashboardInputs {
        keys: &answer.keys,
        live_grants,
        second_factor_missing: who.notices.contains(&LoginNotice::SecondFactorMissing),
        now,
    });
    let session = session_of(who);
    let keys = answer
        .keys
        .iter()
        .map(|k| KeyRow {
            fingerprint: short(&k.fingerprint),
            full: k.fingerprint.to_string(),
            kind: match &k.issuer {
                Issuer::SelfSigned => "self-signed".to_owned(),
                Issuer::Ca { dn } => format!("issued by {dn}"),
            },
            not_before: day(k.not_before),
            not_after: k.not_after.map(day).unwrap_or_default(),
            status: status_word(key_status(k, now)),
            this_one: k.fingerprint == who.key_fingerprint,
            revoke_href: (k.status != KeyStatus::Revoked)
                .then(|| format!("/me/keys/{}/revoke", k.fingerprint)),
            mark_href: k
                .revoked
                .as_ref()
                .filter(|r| k.status == KeyStatus::Revoked && r.reason == REASON_USER)
                .map(|_| format!("/me/keys/{}/compromised", k.fingerprint)),
        })
        .collect();
    let record = &answer.identity.record;
    let shown = if highlight || notice::needed(st, &who.user_id).await {
        Some(NoticeView::current(highlight))
    } else {
        None
    };
    page(
        status,
        &MePage {
            user_id: record.user_id.as_str().to_owned(),
            pseudonym: record.pseudonym.as_ref().map(|p| p.as_str().to_owned()),
            keys,
            claims,
            open_csrf: csrf::issue(&st.csrf, &session, FORM_OPEN, now),
            confirm_csrf: csrf::issue(&st.csrf, &session, FORM_CONFIRM, now),
            tiles,
            recovery: crate::pages::recover::notice(st, who),
            disable: crate::pages::disable::notice(st, who),
            renewal: who.notices.iter().find_map(|n| match n {
                LoginNotice::RenewalAvailable(o) => Some(day(o.presented_not_after)),
                _ => None,
            }),
            notice: shown,
            permanence_line: notice::line(),
            public_page: format!("{}/id/{}", st.origins.public, record.user_id.as_str()),
            is_organisation: record.kind == sigillr_model::Kind::Organisation,
        },
    )
}

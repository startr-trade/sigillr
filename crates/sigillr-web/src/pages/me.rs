//! `GET /me`: the logged-in identity, its keys, claimed key tickets to confirm, and any login
//! notice.

use askama::Template;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use sigillr_account::binding::{self, Due, texts};
use sigillr_account::key_revocation::{REASON_USER, key_status};
use sigillr_account::{LoggedIn, LoginNotice, Refusal};
use sigillr_model::{EffectiveKeyStatus, Issuer, KeyStatus};
use sigillr_pki::fingerprint::short;
use time::OffsetDateTime;
use time::macros::format_description;

use crate::AppState;
use crate::auth::refusal_response;
use crate::csrf;
use crate::pages::dashboard::{self, DashboardInputs, Lifecycle, Tile};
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
    /// `Bound until <date>.` (FTR-022); empty when the key has no binding end.
    pub(crate) binding_until: String,
    /// The key's binding warning, from `binding::texts` (FTR-022), when it has one.
    pub(crate) binding_line: Option<String>,
    /// The badge class of `binding_line`: `ui-badge-ok`, `ui-badge-warn` or `ui-badge-danger`.
    pub(crate) binding_badge: &'static str,
}

/// The binding sentences of a provisional identity (FTR-022).
pub(crate) struct ProvisionalView {
    pub(crate) publish: String,
    pub(crate) expiry: String,
    pub(crate) csrf: String,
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
    /// `Your identity will be parked on <date> …` when no key is valid (FTR-022).
    park_warning: Option<String>,
    /// The provisional banner (FTR-022).
    provisional: Option<ProvisionalView>,
    /// The binding-life line beside the permanence notice (FTR-022).
    binding_line: &'static str,
}

/// The form of the provisional banner's Cancel button (FTR-022).
pub(crate) const FORM_CANCEL_PROVISIONAL: &str = "provisional_cancel";

/// A key's binding line and its badge (FTR-022): the sentences of `binding::texts` only.
fn binding_line(
    k: &sigillr_model::KeyRecord,
    life: &binding::KeyLife,
    this_one: bool,
    confirmed: Option<OffsetDateTime>,
    now: OffsetDateTime,
) -> (Option<String>, &'static str) {
    if k.status == KeyStatus::Revoked || k.revoked.is_some() {
        return (None, "ui-badge-ok");
    }
    if k.not_after.is_some_and(|na| now >= na) {
        return (
            Some(texts::EXPIRED_CERTIFICATE.to_owned()),
            "ui-badge-danger",
        );
    }
    if this_one && let Some(until) = confirmed {
        return (
            Some(texts::fill(texts::CONFIRMED, until.date())),
            "ui-badge-ok",
        );
    }
    match life.due {
        Due::Lapsed { since } => (
            Some(texts::fill(texts::LAPSED, since.date())),
            "ui-badge-danger",
        ),
        Due::Due { until } if !this_one && k.usage == sigillr_model::KeyUsage::Login => (
            Some(texts::fill(texts::DUE_OTHER_KEY, until.date())),
            "ui-badge-warn",
        ),
        _ => (None, "ui-badge-ok"),
    }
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

/// FTR-030 R-8: the organisations `who` administers (or is) whose verified domain fails its
/// re-checks; an unreadable store shows no tile rather than refusing the page.
async fn domain_failures(
    st: &AppState,
    who: &LoggedIn,
    record: &sigillr_model::IdentityRecord,
) -> Vec<dashboard::DomainFailure> {
    let mut orgs = Vec::new();
    if record.kind == sigillr_model::Kind::Organisation {
        orgs.push(record.user_id.clone());
    }
    match st.account.index.memberships_of(&who.user_id).await {
        Ok((refs, _)) => orgs.extend(refs.into_iter().filter(|m| m.admin).map(|m| m.org_user_id)),
        Err(e) => tracing::warn!(error = %e, "memberships unreadable: no domain tiles"),
    }
    match sigillr_account::domain_proof::failing_for(&st.account, who, &orgs).await {
        Ok(list) => list
            .into_iter()
            .map(|(org, domain, lapses)| dashboard::DomainFailure {
                org: org.as_str().to_owned(),
                domain,
                lapses,
            })
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "domain proofs unreadable: no domain tiles");
            Vec::new()
        }
    }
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
        // FTR-022: a provisional registration has no identity in the index yet.
        Ok((None, _)) if crate::pages::lifecycle::is_provisional(who) => {
            return provisional_page(st, who, status);
        }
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
    let policy = st.login.lifecycle_policy();
    let cfg = st.account.lifecycle();
    let confirmed = who.notices.iter().find_map(|n| match n {
        LoginNotice::BindingConfirmed { until } => Some(*until),
        _ => None,
    });
    // FTR-027 T7: the binding-life tiles, only when the instance has a binding life
    let lifecycle = policy.as_ref().map(|p| Lifecycle {
        keys: answer
            .keys
            .iter()
            .filter(|k| {
                !matches!(
                    k.effective_status(now, Some(p)),
                    EffectiveKeyStatus::Revoked | EffectiveKeyStatus::Expired
                )
            })
            .map(|k| (k.fingerprint, binding::key_life(k, Some(p), now, cfg)))
            .collect(),
        identity: binding::identity_life(&answer.keys, Some(p), now, cfg),
        confirmed,
    });
    let domain_failures = domain_failures(st, who, &answer.identity.record).await;
    // FTR-034: organisations that ended, and removals, within the notice window
    let days = st.account.cfg.orgs.end_notice_days;
    let mut org_notices = Vec::new();
    if days > 0 {
        match st.account.index.ended_memberships_of(&who.user_id).await {
            Ok((ended, _)) => org_notices.extend(ended),
            Err(e) => tracing::warn!(error = %e, "index unavailable: /me organisations tile"),
        }
        let since = now - time::Duration::days(i64::from(days));
        match st
            .account
            .index
            .removed_memberships_of(&who.user_id, since)
            .await
        {
            Ok((removed, _)) => org_notices.extend(removed),
            Err(e) => tracing::warn!(error = %e, "index unavailable: /me organisations tile"),
        }
    }
    let tiles = dashboard::build(&DashboardInputs {
        keys: &answer.keys,
        live_grants,
        second_factor_missing: who.notices.contains(&LoginNotice::SecondFactorMissing),
        lifecycle,
        domain_failures,
        now,
        org_notices: &org_notices,
        org_notice_days: days,
    });
    let session = session_of(who);
    let park_warning = binding::identity_life(&answer.keys, policy.as_ref(), now, cfg)
        .park_on
        .map(|d| texts::fill(texts::PARK_WARNING, d.date()));
    let keys = answer
        .keys
        .iter()
        .map(|k| {
            let life = binding::key_life(k, policy.as_ref(), now, cfg);
            let this_one = k.fingerprint == who.key_fingerprint;
            let (line, badge) = binding_line(k, &life, this_one, confirmed, now);
            (k, life, this_one, line, badge)
        })
        .map(|(k, life, _, line, badge)| KeyRow {
            binding_until: life
                .binding_end
                .map(|d| texts::fill(texts::BOUND_UNTIL, d.date()))
                .unwrap_or_default(),
            binding_line: line,
            binding_badge: badge,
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
            park_warning,
            provisional: None,
            binding_line: sigillr_account::notice::BINDING_LINE,
        },
    )
}

/// `/me` of a provisional registration (FTR-022): when it publishes, when it is deleted, and
/// its Cancel button; nothing published to show yet.
fn provisional_page(st: &AppState, who: &LoggedIn, status: StatusCode) -> Response {
    let Some((confirmable_at, expires_at)) = who.notices.iter().find_map(|n| match n {
        LoginNotice::Provisional {
            confirmable_at,
            expires_at,
        } => Some((*confirmable_at, *expires_at)),
        _ => None,
    }) else {
        return refusal_response(&Refusal::NotBound, false);
    };
    let now = st.clock.now();
    let session = session_of(who);
    page(
        status,
        &MePage {
            user_id: who.user_id.as_str().to_owned(),
            pseudonym: None,
            keys: Vec::new(),
            claims: Vec::new(),
            open_csrf: csrf::issue(&st.csrf, &session, FORM_OPEN, now),
            confirm_csrf: csrf::issue(&st.csrf, &session, FORM_CONFIRM, now),
            tiles: Vec::new(),
            recovery: None,
            disable: None,
            renewal: None,
            notice: None,
            permanence_line: notice::line(),
            public_page: format!("{}/id/{}", st.origins.public, who.user_id.as_str()),
            is_organisation: false,
            park_warning: None,
            provisional: Some(ProvisionalView {
                publish: texts::fill(texts::PROVISIONAL, confirmable_at.date()),
                expiry: texts::fill(texts::PROVISIONAL_EXPIRY, expires_at.date()),
                csrf: csrf::issue(&st.csrf, &session, FORM_CANCEL_PROVISIONAL, now),
            }),
            binding_line: sigillr_account::notice::BINDING_LINE,
        },
    )
}

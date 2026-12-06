//! `GET /keeps` on both hosts: what this instance keeps, as facts from the running
//! configuration (FTR-037). The page states facts of the software and is not legal text.

use std::time::Duration;

use askama::Template;
use axum::extract::State;
use axum::response::Response;
use http::StatusCode;
use url::Url;

use crate::pages::page;
use crate::public::PublicState;
use crate::AppState;

/// The figures the keeps page states, taken from the loaded configuration. Immutable, held in an
/// `Arc` in both host states.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepsInfo {
    /// `SIGILLR_AUDIT_RETENTION`.
    pub audit_retention: Duration,
    /// `SIGILLR_REPORT_RETENTION_DAYS`.
    pub report_days: u32,
    /// `SIGILLR_APPEAL_RETENTION_DAYS`.
    pub appeal_days: u32,
    /// `SIGILLR_ALLOWANCE_DAYS`.
    pub allowance_days: u32,
    /// `SIGILLR_PRIVATE_KEEP_ENDED_GRANTS`.
    pub ended_grants: Duration,
    /// `SIGILLR_OPERATOR_NAME`.
    pub operator_name: Option<String>,
    /// `SIGILLR_OPERATOR_PRIVACY_URL`.
    pub privacy_url: Option<Url>,
}

impl Default for KeepsInfo {
    /// The settings' defaults, for tests.
    fn default() -> Self {
        KeepsInfo {
            audit_retention: Duration::from_secs(2557 * 86_400),
            report_days: 90,
            appeal_days: 30,
            allowance_days: 30,
            ended_grants: Duration::from_secs(30 * 86_400),
            operator_name: None,
            privacy_url: None,
        }
    }
}

#[derive(Template)]
#[template(path = "keeps.html")]
struct KeepsPage {
    audit_days: u64,
    audit_years: u64,
    report_days: u32,
    appeal_days: u32,
    allowance_days: u32,
    ended_days: u64,
    operator_name: Option<String>,
    privacy_url: Option<String>,
}

fn days(d: Duration) -> u64 {
    d.as_secs() / 86_400
}

/// The page for `info`: durations in whole days, the audit retention also in whole years.
pub(crate) fn render(info: &KeepsInfo) -> Response {
    let audit_days = days(info.audit_retention);
    page(
        StatusCode::OK,
        &KeepsPage {
            audit_days,
            audit_years: audit_days / 365,
            report_days: info.report_days,
            appeal_days: info.appeal_days,
            allowance_days: info.allowance_days,
            ended_days: days(info.ended_grants),
            operator_name: info.operator_name.clone(),
            privacy_url: info.privacy_url.as_ref().map(|u| u.as_str().to_owned()),
        },
    )
}

/// `GET /keeps` on the certificate host.
pub async fn show(State(st): State<AppState>) -> Response {
    render(&st.keeps)
}

/// `GET /keeps` on the public host.
pub async fn show_public(State(st): State<PublicState>) -> Response {
    render(&st.keeps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    async fn html(info: &KeepsInfo) -> (http::HeaderMap, String) {
        let r = render(info);
        assert_eq!(r.status(), StatusCode::OK);
        let h = r.headers().clone();
        let b = to_bytes(r.into_body(), 1 << 20).await.unwrap();
        (h, String::from_utf8(b.to_vec()).unwrap())
    }

    /// FTR-037 R-6: every section is there.
    #[tokio::test]
    async fn keeps_page_has_every_section() {
        let (_, page) = html(&KeepsInfo::default()).await;
        for id in [
            "public", "private", "never", "kept", "addresses", "cookies",
        ] {
            assert!(page.contains(&format!("id=\"{id}\"")), "section {id}");
        }
        for want in [
            "Public and permanent",
            "Private, and deleted when an identity is irrevocably disabled",
            "Never held",
            "Kept, and for how long",
            "Client addresses",
            "Cookies",
            "TOTP secret",
            "email addresses",
        ] {
            assert!(page.contains(want), "{want}");
        }
    }

    /// FTR-037 R-6, B-061: the page extends the layout and uses its existing components.
    #[tokio::test]
    async fn keeps_page_uses_layout() {
        let (_, page) = html(&KeepsInfo::default()).await;
        for want in [
            "Skip to content",
            "class=\"ui-footer\"",
            "class=\"ui-card",
            "class=\"ui-h1\"",
            "/assets/app.css",
        ] {
            assert!(page.contains(want), "{want}");
        }
        let tpl = include_str!("../../templates/keeps.html");
        assert!(tpl.starts_with("{% extends \"layout.html\" %}"));
    }

    /// FTR-037 R-7, B-078: the figures are the settings' values.
    #[tokio::test]
    async fn retention_figures_follow_settings() {
        let info = KeepsInfo {
            audit_retention: Duration::from_secs(3650 * 86_400),
            report_days: 11,
            appeal_days: 12,
            allowance_days: 13,
            ended_grants: Duration::from_secs(14 * 86_400),
            ..KeepsInfo::default()
        };
        let (_, page) = html(&info).await;
        for want in [
            "3650 days (10 years)",
            "11 days",
            "12 days",
            "13 days",
            "14 days",
        ] {
            assert!(page.contains(want), "{want}");
        }
        let (_, dflt) = html(&KeepsInfo::default()).await;
        assert!(dflt.contains("2557 days (7 years)"));
        assert!(dflt.contains("90 days"));
        assert!(!dflt.contains("3650 days"));
    }

    /// The operator's name and privacy link appear only when set, and are escaped.
    #[tokio::test]
    async fn operator_privacy_link_only_when_set() {
        let (_, none) = html(&KeepsInfo::default()).await;
        assert!(!none.contains("privacy policy"));
        let info = KeepsInfo {
            operator_name: Some("<b>x</b>".into()),
            privacy_url: Some(Url::parse("https://provr.dev/privacy").unwrap()),
            ..KeepsInfo::default()
        };
        let (_, page) = html(&info).await;
        assert!(page.contains("href=\"https://provr.dev/privacy\""));
        assert!(!page.contains("<b>x</b>"));
    }

    /// FTR-037 R-8: the page says no cookie is set and no session is kept, and sets none.
    #[tokio::test]
    async fn states_no_cookies() {
        let (headers, page) = html(&KeepsInfo::default()).await;
        assert!(page.contains("No cookie is set"));
        assert!(page.contains("no session is kept"));
        assert!(headers.get(http::header::SET_COOKIE).is_none());
    }
}

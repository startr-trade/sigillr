//! `GET /.well-known/security.txt` on both hosts (RFC 9116), built from the operator's settings
//! (FTR-037). `Expires` is computed per request, so the file never lapses while the service runs.

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use time::OffsetDateTime;

use crate::AppState;
use crate::operator::OperatorInfo;
use crate::public::PublicState;

/// The answer for `origin` at `now`: 200 `text/plain`, or 404 without a security contact.
pub(crate) fn respond(operator: &OperatorInfo, origin: &str, now: OffsetDateTime) -> Response {
    match operator.security_txt(origin, now) {
        Some(body) => (
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            body,
        )
            .into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The certificate host's handler.
pub async fn show(State(st): State<AppState>) -> Response {
    respond(&st.operator, &st.origins.cert, st.clock.now())
}

/// The public host's handler.
pub async fn show_public(State(st): State<PublicState>) -> Response {
    respond(&st.operator, &st.origins.public, st.clock.now())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::Contact;
    use axum::body::to_bytes;
    use time::macros::datetime;

    fn operator() -> OperatorInfo {
        OperatorInfo {
            security: Some(Contact::parse("mailto:report-security@startr.trade").unwrap()),
            ..OperatorInfo::default()
        }
    }

    async fn body(r: Response) -> String {
        String::from_utf8(to_bytes(r.into_body(), 4096).await.unwrap().to_vec()).unwrap()
    }

    /// FTR-037 R-4: 200 text/plain with Contact, Expires (now plus the validity),
    /// Preferred-Languages and Canonical.
    #[tokio::test]
    async fn security_txt_has_rfc9116_fields() {
        let r = respond(
            &operator(),
            "https://sigillr.example",
            datetime!(2026-06-01 00:00 UTC),
        );
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            r.headers()[header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        let text = body(r).await;
        assert_eq!(
            text,
            "Contact: mailto:report-security@startr.trade\n\
             Expires: 2026-08-30T00:00:00Z\n\
             Preferred-Languages: en\n\
             Canonical: https://sigillr.example/.well-known/security.txt\n"
        );
    }

    /// FTR-037 R-4: Expires follows the clock and the validity setting.
    #[tokio::test]
    async fn expires_rolls_with_the_clock() {
        let mut op = operator();
        let at = |op: &OperatorInfo, now| {
            let op = op.clone();
            async move { body(respond(&op, "https://s.example", now)).await }
        };
        let a = at(&op, datetime!(2026-06-01 00:00 UTC)).await;
        let b = at(&op, datetime!(2026-06-02 12:00 UTC)).await;
        assert!(a.contains("Expires: 2026-08-30T00:00:00Z"));
        assert!(b.contains("Expires: 2026-08-31T12:00:00Z"));
        op.security_txt_validity = std::time::Duration::from_secs(30 * 86_400);
        let c = at(&op, datetime!(2026-06-01 00:00 UTC)).await;
        assert!(c.contains("Expires: 2026-07-01T00:00:00Z"));
    }

    /// FTR-037 R-5: no security contact, no file.
    #[tokio::test]
    async fn security_txt_is_404_without_contact() {
        let r = respond(
            &OperatorInfo::default(),
            "https://sigillr.example",
            datetime!(2026-06-01 00:00 UTC),
        );
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert!(body(r).await.is_empty());
    }
}

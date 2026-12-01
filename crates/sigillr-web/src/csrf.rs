//! Cross-site request forgery guards for the certificate host, and the security headers.
//!
//! There are no cookies, but a browser still sends the client certificate on a forged
//! cross-site POST. Two guards: [`same_origin_guard`] on every POST, and a token
//! ([`issue`], [`verify`]) bound to the certificate, the form and the time in every form.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use data_encoding::BASE64URL_NOPAD;
use hmac::{Hmac, Mac};
use http::{HeaderValue, Method, StatusCode, header};
use sha2::Sha256;
use time::OffsetDateTime;

use crate::auth::CertSession;

/// How long a form token stays valid.
pub const TOKEN_LIFETIME_SECS: i64 = 3600;
/// How far in the future a token's time may be (clock steps between replicas).
const FUTURE_SLACK_SECS: i64 = 60;
const TIME_LEN: usize = 8;
const MAC_LEN: usize = 32;

/// The HMAC key for form tokens (`SIGILLR_CSRF_KEY`, 32 bytes).
#[derive(Clone)]
pub struct CsrfKey([u8; 32]);

impl CsrfKey {
    /// A key from its 32 bytes.
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// A key from the base64 (standard alphabet, padded or not) form of `SIGILLR_CSRF_KEY`.
    pub fn from_base64(s: &str) -> Result<Self, CsrfError> {
        let s = s.trim().trim_end_matches('=');
        let bytes = data_encoding::BASE64_NOPAD
            .decode(s.as_bytes())
            .map_err(|_| CsrfError::Malformed)?;
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| CsrfError::Malformed)?;
        Ok(Self(bytes))
    }
}

impl std::fmt::Debug for CsrfKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CsrfKey(..)")
    }
}

/// Why a form token was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CsrfError {
    /// Not a token (or not a key).
    #[error("malformed form token")]
    Malformed,
    /// Older than an hour, or from the future.
    #[error("the form token has expired")]
    Expired,
    /// Not issued for this certificate and form.
    #[error("the form token does not match")]
    Mismatch,
}

fn mac(key: &CsrfKey, session: &CertSession, form: &str, t: [u8; TIME_LEN]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key.0).expect("HMAC takes any key length");
    m.update(session.key_fingerprint.to_string().as_bytes());
    m.update(&session.cert_der_sha256);
    m.update(form.as_bytes());
    m.update(&t);
    m
}

/// `base64url(t || HMAC-SHA256(key, fp || cert_sha256 || form || t))`, `t` the issue time in
/// seconds (8 bytes, big-endian).
pub fn issue(
    key: &CsrfKey,
    session: &CertSession,
    form: &'static str,
    now: OffsetDateTime,
) -> String {
    let t = now.unix_timestamp().to_be_bytes();
    let tag = mac(key, session, form, t).finalize().into_bytes();
    let mut out = Vec::with_capacity(TIME_LEN + MAC_LEN);
    out.extend_from_slice(&t);
    out.extend_from_slice(&tag);
    BASE64URL_NOPAD.encode(&out)
}

/// Checks a token from [`issue`] for this certificate and form, in constant time.
pub fn verify(
    key: &CsrfKey,
    session: &CertSession,
    form: &'static str,
    token: &str,
    now: OffsetDateTime,
) -> Result<(), CsrfError> {
    let raw = BASE64URL_NOPAD
        .decode(token.as_bytes())
        .map_err(|_| CsrfError::Malformed)?;
    if raw.len() != TIME_LEN + MAC_LEN {
        return Err(CsrfError::Malformed);
    }
    let (t, tag) = raw.split_at(TIME_LEN);
    let t: [u8; TIME_LEN] = t.try_into().map_err(|_| CsrfError::Malformed)?;
    mac(key, session, form, t)
        .verify_slice(tag)
        .map_err(|_| CsrfError::Mismatch)?;
    let age = now.unix_timestamp() - i64::from_be_bytes(t);
    if !(-FUTURE_SLACK_SECS..=TOKEN_LIFETIME_SECS).contains(&age) {
        return Err(CsrfError::Expired);
    }
    Ok(())
}

/// Refuses a state-changing request (anything but GET, HEAD and OPTIONS) whose `Sec-Fetch-Site`
/// is present and not `same-origin`, or whose `Origin` is present and not this host's origin.
/// An `Origin` of exactly `null` passes only when `Sec-Fetch-Site` was present and `same-origin`
/// (a header a page cannot set); `null` is refused in every other case.
/// A request with neither (a command-line client) passes. Layer it on the certificate host.
pub async fn same_origin_guard(req: Request, next: Next) -> Response {
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let headers = req.headers();
    let site = headers.get("sec-fetch-site");
    if let Some(site) = site
        && site.as_bytes() != b"same-origin"
    {
        return cross_origin();
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        if origin.as_bytes() == b"null" {
            if site.is_some_and(|s| s.as_bytes() == b"same-origin") {
                return next.run(req).await;
            }
            return cross_origin();
        }
        let host = req
            .uri()
            .authority()
            .map(|a| a.as_str().to_owned())
            .or_else(|| {
                headers
                    .get(header::HOST)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned)
            });
        let same = match (origin.to_str(), host) {
            (Ok(o), Some(h)) => o.eq_ignore_ascii_case(&format!("https://{h}")),
            _ => false,
        };
        if !same {
            return cross_origin();
        }
    }
    next.run(req).await
}

fn cross_origin() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"error":"cross_origin"}"#,
    )
        .into_response()
}

/// Adds `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`,
/// `Referrer-Policy: same-origin` and `Cache-Control: no-store` to every response.
pub async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'self'; frame-ancestors 'none'"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::routing::post;
    use sigillr_model::Fingerprint;
    use time::macros::datetime;
    use tower::ServiceExt;

    const NOW: OffsetDateTime = datetime!(2026-06-01 12:00 UTC);

    fn session(seed: &[u8]) -> CertSession {
        CertSession {
            key_fingerprint: Fingerprint::of_spki(seed),
            cert_der_sha256: [seed[0]; 32],
        }
    }

    #[test]
    fn token_round_trips_for_its_certificate_and_form() {
        let key = CsrfKey::new([7; 32]);
        let s = session(b"a");
        let t = issue(&key, &s, "signup", NOW);
        assert_eq!(verify(&key, &s, "signup", &t, NOW), Ok(()));
        assert_eq!(
            verify(&key, &s, "signup", &t, NOW + time::Duration::minutes(59)),
            Ok(())
        );
        assert_eq!(
            verify(&key, &s, "signup", &t, NOW + time::Duration::minutes(61)),
            Err(CsrfError::Expired)
        );
        assert_eq!(verify(&key, &s, "claim", &t, NOW), Err(CsrfError::Mismatch));
        assert_eq!(
            verify(&key, &session(b"b"), "signup", &t, NOW),
            Err(CsrfError::Mismatch)
        );
        assert_eq!(
            verify(&CsrfKey::new([8; 32]), &s, "signup", &t, NOW),
            Err(CsrfError::Mismatch)
        );
        assert_eq!(
            verify(&key, &s, "signup", "junk!", NOW),
            Err(CsrfError::Malformed)
        );
    }

    #[test]
    fn key_from_base64() {
        let b64 = data_encoding::BASE64.encode(&[1u8; 32]);
        assert!(CsrfKey::from_base64(&b64).is_ok());
        assert_eq!(
            CsrfKey::from_base64("c2hvcnQ=").unwrap_err(),
            CsrfError::Malformed
        );
    }

    async fn post_with(headers: &[(&str, &str)]) -> StatusCode {
        let app = Router::new()
            .route("/signup", post(|| async { "ok" }))
            .layer(axum::middleware::from_fn(same_origin_guard));
        let mut req = http::Request::post("/signup").header(header::HOST, "login.sigillr.test");
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        app.oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn same_origin_guard_refuses_cross_site_posts() {
        assert_eq!(post_with(&[]).await, StatusCode::OK);
        assert_eq!(
            post_with(&[
                ("sec-fetch-site", "same-origin"),
                ("origin", "https://login.sigillr.test")
            ])
            .await,
            StatusCode::OK
        );
        assert_eq!(
            post_with(&[("sec-fetch-site", "cross-site")]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_with(&[("sec-fetch-site", "same-site")]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_with(&[("origin", "https://evil.test")]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_with(&[("origin", "http://login.sigillr.test")]).await,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn same_origin_guard_accepts_null_origin_from_same_origin_fetch() {
        assert_eq!(
            post_with(&[("sec-fetch-site", "same-origin"), ("origin", "null")]).await,
            StatusCode::OK
        );
        assert_eq!(
            post_with(&[("origin", "null")]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_with(&[("sec-fetch-site", "cross-site"), ("origin", "null")]).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            post_with(&[("sec-fetch-site", "same-site"), ("origin", "null")]).await,
            StatusCode::FORBIDDEN
        );
    }

    async fn served_headers() -> http::HeaderMap {
        let app = Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(security_headers));
        app.oneshot(http::Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap()
            .headers()
            .clone()
    }

    #[tokio::test]
    async fn pages_are_served_with_same_origin_referrer_policy() {
        assert_eq!(
            served_headers().await[header::REFERRER_POLICY],
            "same-origin"
        );
    }

    #[tokio::test]
    async fn security_headers_are_set() {
        let h = &served_headers().await;
        assert_eq!(
            h[header::CONTENT_SECURITY_POLICY],
            "default-src 'self'; frame-ancestors 'none'"
        );
        assert_eq!(h[header::REFERRER_POLICY], "same-origin");
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
    }
}

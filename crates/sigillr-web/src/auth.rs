//! The certificate extractors and the refusal pages.
//!
//! [`CertSession`]: a certificate was presented, nothing more (sign-up, the key claim).
//! [`LoggedIn`]: the full login check on every request; no session state exists.

use askama::Template;
use axum::extract::FromRequestParts;
use axum::response::{Html, IntoResponse, Response};
use http::request::Parts;
use http::{HeaderValue, header};
use sigillr_account::{LoggedIn, Refusal};
use sigillr_model::Fingerprint;
use sigillr_pki::{CertError, parse_client_cert};

use crate::AppState;
use crate::conn::ConnInfo;

/// A presented client certificate, nothing more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSession {
    /// The fingerprint of the certificate's key.
    pub key_fingerprint: Fingerprint,
    /// SHA-256 of the certificate DER.
    pub cert_der_sha256: [u8; 32],
}

/// The rejection of the certificate extractors: the refusal page, or JSON when asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalResponse {
    /// Why.
    pub refusal: Refusal,
    /// Whether the request asked for JSON (`Accept: application/json`).
    pub json: bool,
}

impl IntoResponse for RefusalResponse {
    fn into_response(self) -> Response {
        refusal_response(&self.refusal, self.json)
    }
}

/// True when the request's `Accept` asks for JSON.
pub fn wants_json(parts: &Parts) -> bool {
    parts
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"))
}

/// The request header a client staples its own certificate's OCSP response in (DER,
/// base64url, padding optional; FEAT-017 R-4). TLS-level stapling of a client certificate does
/// not reach the verifier, so the header is the way in.
pub const OCSP_STAPLE_HEADER: &str = "sigillr-ocsp-staple";

/// The stapled OCSP response, if the request carries a decodable one; anything else is ignored
/// (the check then goes on to the responders).
pub fn ocsp_staple(parts: &Parts) -> Option<Vec<u8>> {
    let text = parts.headers.get(OCSP_STAPLE_HEADER)?.to_str().ok()?;
    data_encoding::BASE64URL_NOPAD
        .decode(text.trim().trim_end_matches('=').as_bytes())
        .ok()
}

fn conn(parts: &Parts) -> Option<&ConnInfo> {
    parts.extensions.get::<ConnInfo>()
}

impl<S: Send + Sync> FromRequestParts<S> for CertSession {
    type Rejection = RefusalResponse;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let json = wants_json(parts);
        let refuse = |refusal| RefusalResponse { refusal, json };
        let chain = conn(parts)
            .and_then(|c| c.chain.clone())
            .ok_or(refuse(Refusal::NoCertificate))?;
        let cert = parse_client_cert(&chain).map_err(|e| {
            refuse(match e {
                CertError::Malformed | CertError::BadSelfSignature => Refusal::Malformed,
                CertError::UnsupportedKey | CertError::WeakRsa { .. } => Refusal::UnsupportedKey,
            })
        })?;
        Ok(CertSession {
            key_fingerprint: cert.fingerprint,
            cert_der_sha256: cert.cert_sha256,
        })
    }
}

/// Runs [`sigillr_account::LoginCheck::login`] on the connection's certificate.
impl FromRequestParts<AppState> for LoggedIn {
    type Rejection = RefusalResponse;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let json = wants_json(parts);
        let chain = conn(parts).and_then(|c| c.chain.clone());
        let staple = ocsp_staple(parts);
        let mut who = state
            .login
            .login(chain.as_deref(), staple.as_deref())
            .await
            .map_err(|refusal| RefusalResponse { refusal, json })?;
        who.notices
            .extend(sigillr_account::login_notices(&state.account, &who.user_id).await);
        Ok(who)
    }
}

#[derive(Template)]
#[template(path = "refusal.html")]
pub(crate) struct RefusalPage<'a> {
    pub(crate) title: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) next: &'a str,
    pub(crate) link: Option<(&'a str, &'a str)>,
}

/// The title, the reason and the next step shown for a refusal, and an optional link.
pub(crate) fn wording(
    r: &Refusal,
) -> (
    &'static str,
    &'static str,
    &'static str,
    Option<(&'static str, &'static str)>,
) {
    match r {
        Refusal::NoCertificate => (
            "No certificate",
            "Your browser did not present a client certificate.",
            "Install your certificate in this browser (or this browser profile), then reload the page and choose it when asked.",
            Some(("/certificates", "How to make and install a certificate")),
        ),
        Refusal::Malformed | Refusal::UnsupportedKey => (
            "Certificate not usable",
            "The certificate your browser presented cannot be used here.",
            "Use an X.509 certificate with an ECDSA P-256 or P-384 key, or an RSA key of at least 2048 bits.",
            Some(("/certificates", "How to make and install a certificate")),
        ),
        Refusal::NotYetValid { .. } => (
            "Certificate not valid yet",
            "The certificate your browser presented is not valid yet.",
            "Try again once its validity period has begun, or choose another certificate.",
            None,
        ),
        Refusal::Expired { .. } | Refusal::KeyExpired { .. } => (
            "Certificate expired",
            "The certificate your browser presented has expired, so its key is shown as expired.",
            "Log in with another certificate bound to your identity and add a new key.",
            None,
        ),
        Refusal::IssuerNotAccepted => (
            "Issuer not accepted",
            "The certificate was issued by a certificate authority this site does not accept.",
            "Use a self-signed certificate, or a personal certificate from an accepted or public certificate authority, installed with its intermediate certificates.",
            None,
        ),
        Refusal::ServerCertificate => (
            "Server certificate",
            "This certificate was issued to a web server, not to a person.",
            "Use a personal certificate (one for client authentication or email), or a self-signed one.",
            None,
        ),
        Refusal::NotBound => (
            "Not registered",
            "The certificate your browser presented is not bound to any identity.",
            "Register it to create an identity, or add it to yours from a certificate already bound.",
            Some(("/signup", "Register this certificate")),
        ),
        Refusal::KeyRevoked | Refusal::RevokedByCa => (
            "Key revoked",
            "The key of the certificate your browser presented has been revoked.",
            "Log in with another certificate bound to your identity.",
            None,
        ),
        Refusal::HeldByCa => (
            "Certificate on hold",
            "The certificate authority that issued your certificate has put it on hold. You cannot log in with it, or with another certificate over the same key, while the hold lasts. Nothing has been published: your identity and key are kept.",
            "Ask your certificate authority why. When it lifts the hold, logging in works again by itself. You can log in now with another key bound to your identity.",
            None,
        ),
        Refusal::IdentityNotActive => (
            "Identity not active",
            "The identity this certificate is bound to is no longer active.",
            "Nothing can be done with this identity any more.",
            None,
        ),
        Refusal::RevocationUnknown => (
            "Certificate status unknown",
            "The certificate authority's revocation status for this certificate could not be checked.",
            "Try again in a minute.",
            None,
        ),
        Refusal::Unavailable => (
            "Service unavailable",
            "This site cannot check your certificate right now.",
            "Try again in a minute.",
            None,
        ),
        Refusal::RenewalNeeded { .. } => (
            "Certificate renewed",
            "Your certificate authority renewed this certificate, but its key's recorded validity has ended.",
            "Record the new validity to keep using this key.",
            Some(("/keys/renew", "Record the new validity")),
        ),
        Refusal::NotRenewable => (
            "Nothing to renew",
            "This certificate does not extend its key's recorded validity.",
            "Use the certificate as it is, or log in with another one.",
            None,
        ),
        Refusal::KeyLapsed { .. } => (
            "Key binding lapsed",
            "The binding of this key has lapsed: it was not confirmed by a login in time.",
            "Log in with this certificate in your browser to confirm it again.",
            None,
        ),
        Refusal::IdentityParked { .. } => (
            "Identity parked",
            "The identity this certificate is bound to was parked: it had no valid key for a year. Its history and its user_id are kept.",
            "If this key is still yours and its certificate valid, restore the identity with it.",
            None,
        ),
    }
}

/// The response for a refusal: an HTML page naming the reason and the next step, or with
/// `accept_json` the body `{"error": code, "key_status": …}` (`key_status` only where the
/// refusal has one). `503` answers carry `Retry-After: 60`.
pub fn refusal_response(r: &Refusal, accept_json: bool) -> Response {
    let mut res = if accept_json {
        let mut body = serde_json::json!({ "error": r.code() });
        if let Some(status) = r.key_status() {
            body["key_status"] = serde_json::Value::from(status.as_str());
        }
        (r.http_status(), axum::Json(body)).into_response()
    } else {
        let (title, reason, next, link) = wording(r);
        let page = RefusalPage {
            title,
            reason,
            next,
            link,
        };
        match crate::pages::render_html(&page) {
            Ok(html) => (r.http_status(), Html(html)).into_response(),
            Err(_) => (r.http_status(), r.code()).into_response(),
        }
    };
    if r.http_status() == http::StatusCode::SERVICE_UNAVAILABLE {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::routing::get;
    use http::StatusCode;
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use sigillr_pki::PresentedChain;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tower::ServiceExt;

    use crate::conn::HostRole;

    fn chain(name: &str) -> Arc<PresentedChain> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../sigillr/tests/all/fixtures/pki")
            .join(format!("{name}.cert.pem"));
        Arc::new(PresentedChain {
            leaf: CertificateDer::from_pem_file(path).unwrap(),
            intermediates: vec![],
        })
    }

    fn info(chain: Option<Arc<PresentedChain>>) -> ConnInfo {
        ConnInfo {
            role: HostRole::Certificate,
            sni: None,
            chain,
        }
    }

    async fn body(res: Response) -> String {
        String::from_utf8(to_bytes(res.into_body(), 1 << 20).await.unwrap().to_vec()).unwrap()
    }

    #[tokio::test]
    async fn refusal_json_names_code_and_key_status() {
        let not_after = time::macros::datetime!(2026-02-01 00:00 UTC);
        let res = refusal_response(&Refusal::Expired { not_after }, true);
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let v: serde_json::Value = serde_json::from_str(&body(res).await).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"error": "certificate_expired", "key_status": "expired"})
        );

        let res = refusal_response(&Refusal::NoCertificate, true);
        let v: serde_json::Value = serde_json::from_str(&body(res).await).unwrap();
        assert_eq!(v, serde_json::json!({"error": "no_certificate"}));
    }

    /// FEAT-038 R-2: the "No certificate" and the unusable-certificate refusals link to the
    /// instructions; the JSON answer is unchanged.
    #[tokio::test]
    async fn no_certificate_screen_links_instructions() {
        for r in [
            Refusal::NoCertificate,
            Refusal::Malformed,
            Refusal::UnsupportedKey,
        ] {
            let html = body(refusal_response(&r, false)).await;
            assert!(html.contains("href=\"/certificates\""), "{html}");
        }
        let res = refusal_response(&Refusal::NoCertificate, true);
        let v: serde_json::Value = serde_json::from_str(&body(res).await).unwrap();
        assert_eq!(v, serde_json::json!({"error": "no_certificate"}));
    }

    #[tokio::test]
    async fn unknown_status_is_503_with_retry_after() {
        let res = refusal_response(&Refusal::RevocationUnknown, false);
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(res.headers()[header::RETRY_AFTER], "60");
    }

    /// FTR-013 R-1: the hold's page names the CA and says nothing was published; JSON is
    /// `certificate_on_hold` with key status `suspended`, 403 with no Retry-After.
    #[tokio::test]
    async fn hold_refusal_page_names_the_ca() {
        let res = refusal_response(&Refusal::HeldByCa, false);
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(res.headers().get(header::RETRY_AFTER).is_none());
        let html = body(res).await;
        assert!(html.contains("Certificate on hold"), "{html}");
        assert!(
            html.contains(
                "The certificate authority that issued your certificate has put it on hold"
            )
        );
        assert!(html.contains("Nothing has been published"));
        assert!(html.contains("Ask your certificate authority why"));
        assert!(!html.contains("href=\"/signup\""), "no action link");
        let (_, _, _, link) = wording(&Refusal::HeldByCa);
        assert_eq!(link, None);

        let res = refusal_response(&Refusal::HeldByCa, true);
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let v: serde_json::Value = serde_json::from_str(&body(res).await).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"error": "certificate_on_hold", "key_status": "suspended"})
        );
    }

    #[tokio::test]
    async fn not_registered_page_links_to_signup() {
        let html = body(refusal_response(&Refusal::NotBound, false)).await;
        assert!(html.contains("Not registered"));
        assert!(html.contains("href=\"/signup\""));
    }

    async fn session_for(info: Option<ConnInfo>, json: bool) -> Response {
        let app = Router::new().route(
            "/",
            get(|s: CertSession| async move { sigillr_model::id::to_hex(&s.cert_der_sha256) }),
        );
        let mut req = http::Request::get("/");
        if json {
            req = req.header(header::ACCEPT, "application/json");
        }
        let mut req = req.body(Body::empty()).unwrap();
        if let Some(i) = info {
            req.extensions_mut().insert(i);
        }
        app.oneshot(req).await.unwrap()
    }

    #[tokio::test]
    async fn cert_session_needs_a_presented_certificate() {
        let res = session_for(Some(info(None)), true).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(body(res).await.contains("no_certificate"));
        assert_eq!(
            session_for(None, false).await.status(),
            StatusCode::FORBIDDEN
        );

        let res = session_for(Some(info(Some(chain("s1")))), false).await;
        assert_eq!(res.status(), StatusCode::OK);
        let expected =
            sigillr_model::id::to_hex(&sigillr_pki::crypto::sha256(chain("s1").leaf.as_ref()));
        assert_eq!(body(res).await, expected);
    }
}

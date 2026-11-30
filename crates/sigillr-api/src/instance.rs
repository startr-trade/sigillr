//! The instance document (FTR-006): the instance's origin, the pins of its TLS keys, the
//! registry's signing keys, where to clone the registry from and the OIDC issuer, served
//! without a certificate at `/.well-known/sigillr-instance.json`. The same bytes are printed by
//! `sigillr instance`, so two copies compare with `diff`; the document carries no time.

use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::ApiState;
use crate::answer::Problem;

/// The path the document is served at.
pub const INSTANCE_PATH: &str = "/.well-known/sigillr-instance.json";

/// The document. Its fields serialise in this order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct InstanceDocument {
    /// The document's format: 1.
    pub format: u32,
    /// The instance's name: its origin (it has no separate display name).
    pub name: String,
    /// `SIGILLR_PUBLIC_ORIGIN`, without a trailing `/`; lookup answers carry it as `instance`.
    pub origin: String,
    /// The OpenID Connect issuer: the origin.
    pub oidc_issuer: String,
    /// Where the registry is cloned from: `<origin>/registry.git`.
    pub registry_clone_url: String,
    /// `SIGILLR_CERT_ORIGIN`, without a trailing `/`; `null` in single-host mode.
    pub certificate_host: Option<String>,
    /// The pins of each host's TLS keys.
    pub tls_pins: TlsPins,
    /// The keys the registry's commits and ops are signed with: the service key first.
    pub registry_signing_keys: Vec<SigningKey>,
}

/// The pins of the TLS keys of both hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TlsPins {
    /// The public host.
    pub public_host: HostPins,
    /// The certificate host; `null` in single-host mode.
    pub certificate_host: Option<HostPins>,
}

/// One host's pins, each `sha256//<base64 of the SHA-256 of the SubjectPublicKeyInfo>`, the form
/// `curl --pinnedpubkey` and `sigillr-client` take.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HostPins {
    /// The pin of the key in use.
    pub current: Vec<String>,
    /// The pin of the next key, when one is configured; empty otherwise.
    pub next: Vec<String>,
}

/// Which configured key a signing key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SignerRole {
    /// The service's own signing key.
    Service,
    /// A key of `SIGILLR_REGISTRY_EXTRA_SIGNERS_FILE`.
    Extra,
}

impl From<sigillr_store::SignerRole> for SignerRole {
    fn from(r: sigillr_store::SignerRole) -> SignerRole {
        match r {
            sigillr_store::SignerRole::Service => SignerRole::Service,
            sigillr_store::SignerRole::Extra => SignerRole::Extra,
        }
    }
}

/// A registry signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct SigningKey {
    /// `service` or `extra`.
    pub role: SignerRole,
    /// The OpenSSH public key line, without comment.
    pub key: String,
    /// The OpenSSH `SHA256:` fingerprint.
    pub fingerprint: String,
    /// The line a verifier puts in the `allowed_signers` file `sigillr sync` trusts.
    pub allowed_signers_line: String,
}

impl From<sigillr_store::PublishedSigner> for SigningKey {
    fn from(s: sigillr_store::PublishedSigner) -> SigningKey {
        SigningKey {
            role: s.role.into(),
            key: s.key,
            fingerprint: s.fingerprint,
            allowed_signers_line: s.allowed_signers_line,
        }
    }
}

impl InstanceDocument {
    /// The document's bytes: two-space indented JSON with one trailing newline.
    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).unwrap_or_default();
        s.push('\n');
        s
    }
}

/// Why the document cannot be built. Names the setting whose file failed, never a path or key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceError {
    setting: Option<&'static str>,
}

impl InstanceError {
    /// The file named by `setting` cannot be read or is not what it must be.
    pub fn setting(setting: &'static str) -> InstanceError {
        InstanceError {
            setting: Some(setting),
        }
    }

    /// No document is available at all (no source).
    pub fn unavailable() -> InstanceError {
        InstanceError { setting: None }
    }

    /// The setting whose file failed, if one did.
    pub fn setting_name(&self) -> Option<&'static str> {
        self.setting
    }
}

impl std::fmt::Display for InstanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.setting {
            Some(s) => write!(f, "cannot read the instance document: {s}"),
            None => f.write_str("cannot read the instance document"),
        }
    }
}

impl std::error::Error for InstanceError {}

/// Where the served document comes from.
pub trait InstanceSource: Send + Sync {
    /// The current document.
    fn document(&self) -> Result<Arc<InstanceDocument>, InstanceError>;
}

/// A source with no document: every request answers `503 instance_unavailable`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoInstance;

impl InstanceSource for NoInstance {
    fn document(&self) -> Result<Arc<InstanceDocument>, InstanceError> {
        Err(InstanceError::unavailable())
    }
}

/// The answer for `source`: `200` with the document, or `503 instance_unavailable`.
pub fn respond(source: &dyn InstanceSource) -> Response {
    match source.document() {
        Ok(doc) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=60"),
            ],
            doc.to_json(),
        )
            .into_response(),
        Err(_) => {
            let problem = Problem {
                problem_type: "about:blank".to_owned(),
                title: "Service Unavailable".to_owned(),
                status: 503,
                detail: "The instance document cannot be read now; retry later.".to_owned(),
                code: "instance_unavailable".to_owned(),
                registry_commit: None,
                cache_max_age: None,
                reason: None,
            };
            let mut r = problem.into_response();
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(60u32));
            r
        }
    }
}

/// The instance document.
///
/// The instance's origin, the pins of its TLS keys (the one in use and the next), the
/// registry's signing keys, where to clone the registry from and the OIDC issuer. Needs no
/// certificate. Compare it with a copy the operator publishes elsewhere before trusting it.
#[utoipa::path(
    get,
    path = "/.well-known/sigillr-instance.json",
    tag = "instance",
    operation_id = "get_instance",
    responses(
        (status = 200, description = "The instance document", body = InstanceDocument,
         headers(
             ("Cache-Control" = String, description = "`public, max-age=60`")
         )),
        (status = 503, description = "`instance_unavailable`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Retry-After" = u32, description = "60")
         ))
    )
)]
pub(crate) async fn get_instance(State(s): State<ApiState>) -> Response {
    respond(s.instance.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn instance_handler_answers_503_when_unreadable() {
        let r = respond(&NoInstance);
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        let h = r.headers();
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::RETRY_AFTER], "60");
        assert_eq!(h[header::CONTENT_TYPE], "application/problem+json");
        let body = axum::body::to_bytes(r.into_body(), usize::MAX)
            .await
            .expect("body");
        let p: Problem = serde_json::from_slice(&body).expect("a problem");
        assert_eq!(p.code, "instance_unavailable");
        assert_eq!(p.status, 503);
    }

    #[test]
    fn to_json_is_pretty_with_a_final_newline() {
        let doc = InstanceDocument {
            format: 1,
            name: "https://a".into(),
            origin: "https://a".into(),
            oidc_issuer: "https://a".into(),
            registry_clone_url: "https://a/registry.git".into(),
            certificate_host: None,
            tls_pins: TlsPins {
                public_host: HostPins {
                    current: vec!["sha256//x=".into()],
                    next: vec![],
                },
                certificate_host: None,
            },
            registry_signing_keys: vec![],
        };
        let s = doc.to_json();
        assert!(s.starts_with("{\n  \"format\": 1,\n  \"name\""));
        assert!(s.ends_with("}\n") && !s.ends_with("\n\n"));
        assert!(s.contains("\"certificate_host\": null"));
    }
}

//! `POST /v1/sigstore/resolve`: which sigillr identity a Sigstore signing certificate names, and
//! its status now. Shared with the gRPC `ResolveSigstore`.

#![allow(
    clippy::result_large_err,
    reason = "Problem is the error the Design names; an error answer is rare and leaves at once"
)]

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, header};
use serde::{Deserialize, Serialize};
use sigillr_model::UserId;
use sigillr_telemetry::ResolveOutcome;
use time::OffsetDateTime;
use utoipa::ToSchema;

use super::chain::{TrustRoots, verify_chain};
use super::{ResolveError, parse_leaf};
use crate::ApiState;
use crate::answer::{Identity, IdentityStatus, Problem, Proofing};
use crate::fresh::{fresh, verified_head};
use crate::lookup::{COMMIT_HEADER, instance};

/// The REST path.
pub const RESOLVE_PATH: &str = "/v1/sigstore/resolve";

/// Room for the JSON around the certificate when the body is read.
const BODY_SLACK: usize = 1024;

/// The resolver's configuration: `ApiState.sigstore`.
#[derive(Debug, Clone)]
pub struct SigstoreCfg {
    /// The Fulcio roots and intermediates (`SIGILLR_SIGSTORE_ROOTS`).
    pub roots: TrustRoots,
    /// The largest certificate accepted, in bytes (`SIGILLR_SIGSTORE_MAX_CERT_BYTES`).
    pub max_cert_bytes: usize,
    /// The most certificates above the leaf (`SIGILLR_SIGSTORE_MAX_CHAIN_DEPTH`).
    pub max_chain_depth: usize,
}

/// What a certificate names, once checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The identity named in the certificate's `username` SAN.
    pub user_id: UserId,
    /// The certificate's `notBefore`.
    pub not_before: OffsetDateTime,
    /// The certificate's `notAfter`.
    pub not_after: OffsetDateTime,
}

/// The request: one PEM certificate.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ResolveRequest {
    /// The Sigstore signing certificate, PEM (one `CERTIFICATE` block).
    pub certificate: String,
}

/// The identity a certificate names, and its status now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Resolved {
    /// The user_id the certificate names.
    pub user_id: String,
    /// The identity's lifecycle status now.
    pub status: IdentityStatus,
    /// The identity's proofing level.
    pub proofing: Proofing,
    /// The OIDC issuer the certificate was issued for: this instance's origin.
    pub issuer: String,
    /// The certificate's `notBefore` (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    /// The certificate's `notAfter` (RFC 3339).
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    /// The registry commit the identity was read at.
    pub registry_commit: String,
}

/// The checks that need no index, in order: the size of the PEM, [`parse_leaf`],
/// [`verify_chain`] at the leaf's `notBefore`, the issuer extension equal to `issuer` byte for
/// byte, then exactly one `username` SAN `<user_id>!<subject domain>` whose suffix is the host of
/// `issuer` without its port (case-insensitive) and whose user_id, lower-cased, has the grammar
/// of a stored user_id. CPU only.
pub fn check_certificate(
    issuer: &str,
    cert_pem: &str,
    cfg: &SigstoreCfg,
) -> Result<Claim, ResolveError> {
    if cert_pem.len() > cfg.max_cert_bytes {
        return Err(ResolveError::TooLarge);
    }
    let leaf = parse_leaf(cert_pem)?;
    verify_chain(&leaf, &cfg.roots, leaf.not_before, cfg.max_chain_depth)?;
    if leaf.oidc_issuer != issuer {
        return Err(ResolveError::WrongIssuer);
    }
    let [username] = leaf.usernames.as_slice() else {
        return Err(ResolveError::NoIdentityInSan);
    };
    let (id, domain) = username
        .rsplit_once('!')
        .ok_or(ResolveError::NoIdentityInSan)?;
    let host = issuer_host(issuer).ok_or(ResolveError::NoIdentityInSan)?;
    if !domain.eq_ignore_ascii_case(host) {
        return Err(ResolveError::NoIdentityInSan);
    }
    let user_id =
        UserId::from_registry(&id.to_lowercase()).map_err(|_| ResolveError::NoIdentityInSan)?;
    Ok(Claim {
        user_id,
        not_before: leaf.not_before,
        not_after: leaf.not_after,
    })
}

/// The host of an origin (`https://host[:port]`), without its port.
fn issuer_host(origin: &str) -> Option<&str> {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next()?,
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    };
    (!host.is_empty()).then_some(host)
}

/// The problem a refusal answers with.
pub(crate) fn problem(e: ResolveError, commit: Option<String>) -> Problem {
    let (status, title, code, detail) = match e {
        ResolveError::Malformed => (
            400,
            "Bad Request",
            "invalid_request",
            "the body must be JSON {\"certificate\": \"<one PEM certificate>\"}",
        ),
        ResolveError::TooLarge => (
            413,
            "Content Too Large",
            "request_too_large",
            "the body or the certificate is over the limit",
        ),
        ResolveError::NotCodeSigning
        | ResolveError::UntrustedChain
        | ResolveError::WrongIssuer
        | ResolveError::NoIdentityInSan => (
            422,
            "Unprocessable Content",
            "certificate_not_accepted",
            "the certificate does not name an identity of this instance",
        ),
        ResolveError::IdentityNotFound => (
            404,
            "Not Found",
            "identity_not_found",
            "no identity has this user_id",
        ),
        ResolveError::NotConfigured => (
            501,
            "Not Implemented",
            "sigstore_not_configured",
            "this instance resolves no Sigstore certificates",
        ),
    };
    Problem {
        problem_type: "about:blank".to_owned(),
        title: title.to_owned(),
        status,
        detail: detail.to_owned(),
        code: code.to_owned(),
        registry_commit: commit,
        cache_max_age: None,
        reason: e.reason().map(str::to_owned),
    }
}

fn outcome(e: ResolveError) -> ResolveOutcome {
    match e {
        ResolveError::Malformed => ResolveOutcome::Malformed,
        ResolveError::TooLarge => ResolveOutcome::TooLarge,
        ResolveError::NotCodeSigning => ResolveOutcome::NotCodeSigning,
        ResolveError::UntrustedChain => ResolveOutcome::UntrustedChain,
        ResolveError::WrongIssuer => ResolveOutcome::WrongIssuer,
        ResolveError::NoIdentityInSan => ResolveOutcome::NoIdentityInSan,
        ResolveError::IdentityNotFound => ResolveOutcome::NotFound,
        ResolveError::NotConfigured => ResolveOutcome::NotConfigured,
    }
}

/// Resolves `cert_pem` (or the refusal reading the request already gave) and records the outcome
/// once: the 200 answer, or the problem.
pub(crate) async fn resolve(
    s: &ApiState,
    cert_pem: Result<String, ResolveError>,
) -> Result<Resolved, Problem> {
    let r = resolve_inner(s, cert_pem).await;
    s.metrics.sigstore_resolve(match &r {
        Ok(_) => ResolveOutcome::Ok,
        Err((o, _)) => *o,
    });
    r.map_err(|(_, p)| p)
}

async fn resolve_inner(
    s: &ApiState,
    cert_pem: Result<String, ResolveError>,
) -> Result<Resolved, (ResolveOutcome, Problem)> {
    let refuse = |e: ResolveError| (outcome(e), problem(e, None));
    let unavailable = |p: Problem| (ResolveOutcome::Unavailable, p);
    let cfg: Arc<SigstoreCfg> = s
        .sigstore
        .clone()
        .ok_or_else(|| refuse(ResolveError::NotConfigured))?;
    let pem = cert_pem.map_err(refuse)?;
    fresh(s).await.map_err(unavailable)?;
    let head = verified_head(&s.reader).map_err(unavailable)?;
    let issuer = instance(s, head).map_err(unavailable)?;
    let claim = {
        let issuer = issuer.clone();
        tokio::task::spawn_blocking(move || check_certificate(&issuer, &pem, &cfg))
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "sigstore check did not finish");
                unavailable(Problem::index_unavailable())
            })?
            .map_err(refuse)?
    };
    let (answer, commit) = s
        .source
        .identity(&claim.user_id)
        .await
        .map_err(unavailable)?;
    let now = time::OffsetDateTime::now_utc();
    let Some(answer) = answer else {
        // DEF-049: a parked identity, then a provisional registration, as the identity lookup.
        let found = crate::lookup::parked_or_provisional_identity(s, &claim.user_id, commit, now)
            .await
            .map_err(unavailable)?;
        let Some((found, _)) = found else {
            let e = ResolveError::IdentityNotFound;
            return Err((outcome(e), problem(e, Some(commit.to_string()))));
        };
        return Ok(Resolved {
            user_id: claim.user_id.as_str().to_owned(),
            status: found.identity.status,
            proofing: found.identity.proofing,
            issuer,
            not_before: claim.not_before,
            not_after: claim.not_after,
            registry_commit: found.registry_commit,
        });
    };
    let identity = Identity::from_view(&answer.identity, now);
    Ok(Resolved {
        user_id: claim.user_id.as_str().to_owned(),
        status: identity.status,
        proofing: identity.proofing,
        issuer,
        not_before: claim.not_before,
        not_after: claim.not_after,
        registry_commit: commit.to_string(),
    })
}

/// The request body, read with the resolver's own limit and parsed.
async fn read_request(body: Body, cfg: &SigstoreCfg) -> Result<String, ResolveError> {
    let limit = cfg.max_cert_bytes.saturating_add(BODY_SLACK);
    let bytes = axum::body::to_bytes(body, limit)
        .await
        .map_err(|_| ResolveError::TooLarge)?;
    let req: ResolveRequest =
        serde_json::from_slice(&bytes).map_err(|_| ResolveError::Malformed)?;
    Ok(req.certificate)
}

/// Resolve a Sigstore signing certificate to the identity it names.
///
/// Takes a signing certificate a Fulcio trusting this instance issued for a sigillr login, checks
/// its chain to the configured Fulcio roots at its issue time, its issuer and its `username` SAN
/// (`<user_id>!<this host>`), and answers the identity's status now. Rekor inclusion and the
/// signature over the artefact stay the verifier's to check.
#[utoipa::path(
    post,
    path = "/v1/sigstore/resolve",
    tag = "interop",
    operation_id = "resolve_sigstore",
    request_body(content = ResolveRequest, content_type = "application/json"),
    responses(
        (status = 200, description = "The identity the certificate names, at any status: a provisional registration and a parked identity included", body = Resolved,
         headers(
             ("Cache-Control" = String, description = "`no-store`"),
             ("Sigillr-Registry-Commit" = String, description = "The registry commit read at")
         )),
        (status = 400, description = "`invalid_request`", body = Problem,
         content_type = "application/problem+json"),
        (status = 404, description = "`identity_not_found`", body = Problem,
         content_type = "application/problem+json"),
        (status = 413, description = "`request_too_large`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`certificate_not_accepted`, with `reason` `not_code_signing`, \
                                      `untrusted_chain`, `wrong_issuer` or `no_identity_in_san`",
         body = Problem, content_type = "application/problem+json"),
        (status = 501, description = "`sigstore_not_configured`", body = Problem,
         content_type = "application/problem+json"),
        (status = 503, description = "`index_behind`, `index_unavailable` or `registry_not_verified`", body = Problem,
         content_type = "application/problem+json",
         headers(
             ("Retry-After" = u32, description = "1 for `index_behind`, 5 for `index_unavailable`, 60 for `registry_not_verified`")
         ))
    )
)]
pub(crate) async fn resolve_sigstore(State(s): State<ApiState>, body: Body) -> Response {
    let pem = match &s.sigstore {
        None => Err(ResolveError::NotConfigured),
        Some(cfg) => read_request(body, cfg).await,
    };
    let mut r = match resolve(&s, pem).await {
        Ok(resolved) => {
            let commit = HeaderValue::from_str(&resolved.registry_commit).ok();
            let mut r = Json(resolved).into_response();
            if let Some(v) = commit {
                r.headers_mut().insert(COMMIT_HEADER, v);
            }
            r
        }
        Err(p) => p.into_response(),
    };
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

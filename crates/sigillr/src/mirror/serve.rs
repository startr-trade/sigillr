//! A mirror's router: the lookup API behind an allowlist guard, and its readiness (FTR-002).

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{HeaderValue, Method, StatusCode, header};
use sigillr_api::ApiState;
use sigillr_api::health::{Readiness, ReadinessSource, async_trait};
use sigillr_store::Reader;

/// The problem type of a refused request.
pub const PROBLEM_TYPE: &str = "urn:sigillr:problem:mirror-read-only";
/// The problem code of a refused request.
pub const PROBLEM_CODE: &str = "not_served_by_a_mirror";

/// The paths read with `GET`, `HEAD` or `OPTIONS` that a mirror serves, exactly.
const READ_EXACT: [&str; 4] = ["/openapi.json", "/docs", "/healthz", "/readyz"];
/// The path prefixes read with `GET`, `HEAD` or `OPTIONS` that a mirror serves (something must
/// follow the prefix).
const READ_PREFIXES: [&str; 4] = ["/v1/keys/", "/v1/identities/", "/docs/", "/registry.git/"];
/// The gRPC calls (`POST`) a mirror serves.
const RPCS: [&str; 3] = [
    "/sigillr.lookup.v1.Lookup/GetKey",
    "/sigillr.lookup.v1.Lookup/GetIdentity",
    "/sigillr.lookup.v1.Lookup/MembershipSpans",
];

/// Whether a mirror serves `method` on `path`: an allowlist of paths, so a route added later is
/// refused until this list names it.
pub fn served(method: &Method, path: &str) -> bool {
    if *method == Method::POST {
        return RPCS.contains(&path);
    }
    if !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    // the memberships read is the online service's (FEAT-046), though it sits under a served prefix
    if path.starts_with("/v1/identities/") && path.ends_with("/memberships") {
        return false;
    }
    // one identity's membership spans in one organisation are read from the registry (FTR-036)
    if is_spans_path(path) {
        return true;
    }
    READ_EXACT.contains(&path)
        || READ_PREFIXES
            .iter()
            .any(|p| path.len() > p.len() && path.starts_with(p))
}

/// `/v1/orgs/{org}/members/{user_id}/spans`, and nothing else under `/v1/orgs/`.
fn is_spans_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/v1/orgs/") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('/').collect();
    matches!(parts.as_slice(), [org, "members", user, "spans"] if !org.is_empty() && !user.is_empty())
}

/// The guard around [`sigillr_api::router`] over `state` (a mirror's: a snapshot source and no
/// CA status): what [`served`] allows reaches the lookup API, everything else (the site, the
/// account routes, OAuth and OIDC, the instance document, the interoperability routes) answers
/// `409` naming the instance whose registry this mirrors.
pub fn router(state: ApiState) -> Router {
    let instance = instance_of(&state.reader);
    Router::new()
        .fallback_service(sigillr_api::router(state))
        .layer(axum::middleware::from_fn_with_state(instance, guard))
}

/// The origin the registry names at its head: the instance a sync compared with its pin.
fn instance_of(reader: &Reader) -> String {
    reader
        .head()
        .and_then(|h| reader.snapshot(h))
        .and_then(|s| s.origin())
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "registry origin unreadable");
            "the online service".to_owned()
        })
}

async fn guard(State(instance): State<String>, req: Request, next: Next) -> Response {
    if served(req.method(), req.uri().path()) {
        return next.run(req).await;
    }
    refused(&instance)
}

/// The `409` problem: no session, no certificate request, not cached.
fn refused(instance: &str) -> Response {
    let body = serde_json::json!({
        "type": PROBLEM_TYPE,
        "title": "Not served by a mirror",
        "status": 409,
        "code": PROBLEM_CODE,
        "detail": format!(
            "This is a read-only mirror of {instance}. Register, log in and change anything at {instance}."
        ),
    });
    let mut r = (StatusCode::CONFLICT, axum::Json(body)).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// A mirror's `/readyz`: ready while the copy's head reads as verified; there is no index and
/// no private store to report.
pub struct MirrorReadiness {
    reader: Reader,
}

impl MirrorReadiness {
    /// Readiness over the copy `reader` serves.
    pub fn new(reader: Reader) -> MirrorReadiness {
        MirrorReadiness { reader }
    }
}

#[async_trait]
impl ReadinessSource for MirrorReadiness {
    async fn readiness(&self) -> Readiness {
        let reader = self.reader.clone();
        let registry = tokio::task::spawn_blocking(move || {
            reader.integrity().not_verified().is_none() && reader.head().is_ok()
        })
        .await
        .unwrap_or(false);
        let problems = if registry {
            Vec::new()
        } else {
            vec!["registry: the copy is not verified; restart the mirror".to_owned()]
        };
        Readiness::new(registry, true, true, problems)
    }
}

#[cfg(test)]
mod spans_route_tests {
    use super::*;

    #[test]
    fn mirror_serves_membership_spans() {
        assert!(served(&Method::GET, "/v1/orgs/acme/members/bob/spans"));
        assert!(served(
            &Method::POST,
            "/sigillr.lookup.v1.Lookup/MembershipSpans"
        ));
        assert!(!served(&Method::GET, "/v1/orgs/acme/members"));
        assert!(!served(&Method::GET, "/v1/orgs/acme/members/bob"));
        assert!(!served(&Method::GET, "/v1/orgs//members/bob/spans"));
        assert!(!served(&Method::POST, "/v1/orgs/acme/members/bob/spans"));
    }
}

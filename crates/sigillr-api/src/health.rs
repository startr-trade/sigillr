//! `/healthz` and `/readyz`, the operator routes. They are not part of the public contract
//! (`openapi.json`), which describes only the `/v1` lookups.
//!
//! Readiness comes from a [`ReadinessSource`] that the crate composing the server implements
//! (`sigillr`'s `Service`), so this crate does not depend on it.

use std::sync::Arc;

use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use http::StatusCode;
use serde::Serialize;

pub use tonic::async_trait;

/// Whether the service can answer: the body of `/readyz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Readiness {
    /// The registry is open and its head readable.
    pub registry: bool,
    /// The index is reachable and caught up to the registry's head within the catch-up timeout.
    pub index: bool,
    /// The private store is reachable and migrated (reported; not required).
    pub private: bool,
    /// One line per part that is not ready, saying why.
    pub problems: Vec<String>,
    /// The audit sink (FTR-001), when the composing crate reports it. It never makes the
    /// service unready: lookups and logins go on while the store or the spool is short.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditReadiness>,
}

/// The audit detail of `/readyz`: `{"sink": "tracing"}` on a development instance without
/// object storage; with it, `{"sink": "s3", "accepting": …, "upload_halted": …}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct AuditReadiness {
    /// `tracing` (events are only logged) or `s3` (the object-locked bucket).
    pub sink: &'static str,
    /// New audited actions may start; when false they are answered 503 `audit_unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepting: Option<bool>,
    /// Uploading stopped because an object with other contents holds a segment's key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_halted: Option<bool>,
}

impl AuditReadiness {
    /// A development instance: events are only logged.
    pub fn tracing() -> AuditReadiness {
        AuditReadiness {
            sink: "tracing",
            accepting: None,
            upload_halted: None,
        }
    }

    /// The S3 sink's state.
    pub fn s3(accepting: bool, upload_halted: bool) -> AuditReadiness {
        AuditReadiness {
            sink: "s3",
            accepting: Some(accepting),
            upload_halted: Some(upload_halted),
        }
    }
}

impl Readiness {
    /// The readiness of each part, and why the ones that are not ready are not.
    pub fn new(registry: bool, index: bool, private: bool, problems: Vec<String>) -> Readiness {
        Readiness {
            registry,
            index,
            private,
            problems,
            audit: None,
        }
    }

    /// The same readiness with the audit sink's detail.
    pub fn with_audit(mut self, audit: AuditReadiness) -> Readiness {
        self.audit = Some(audit);
        self
    }

    /// Ready when the registry and the index are; the private store is not required.
    pub fn ready(&self) -> bool {
        self.registry && self.index
    }
}

/// Where `/readyz` gets its answer: implemented by the crate that composes the server.
#[async_trait]
pub trait ReadinessSource: Send + Sync {
    /// The readiness of the registry, the index and the private store, checked now.
    async fn readiness(&self) -> Readiness;
}

/// The state of `/readyz`.
pub type ReadyState = Arc<dyn ReadinessSource>;

/// Always ready, with no problems: the readiness of tests and benches.
pub struct AlwaysReady;

#[async_trait]
impl ReadinessSource for AlwaysReady {
    async fn readiness(&self) -> Readiness {
        Readiness::new(true, true, true, vec![])
    }
}

/// 200 while the process runs.
async fn healthz() -> StatusCode {
    StatusCode::OK
}

/// 200 with the readiness when ready, 503 with the same body when not.
async fn readyz(State(s): State<ReadyState>) -> (StatusCode, Json<Readiness>) {
    let r = s.readiness().await;
    let status = if r.ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(r))
}

/// `/healthz` and `/readyz` on `ready`.
pub(crate) fn router(ready: ReadyState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(ready)
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;

    struct Fake(Readiness);

    #[async_trait]
    impl ReadinessSource for Fake {
        async fn readiness(&self) -> Readiness {
            self.0.clone()
        }
    }

    async fn get(ready: Readiness, uri: &str) -> (StatusCode, serde_json::Value) {
        let resp = router(Arc::new(Fake(ready)))
            .oneshot(Request::get(uri).body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or_default())
    }

    /// T4: `/readyz` is 200 with the readiness when the registry and the index are ready (the
    /// private store reported, not required), and 503 with the same body when not; `/healthz` is
    /// 200 either way.
    #[tokio::test]
    async fn readyz_reports_readiness() {
        let ready = Readiness::new(true, true, false, vec!["private store: down".to_owned()]);
        let (st, body) = get(ready, "/readyz").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body,
            serde_json::json!({"registry": true, "index": true, "private": false,
                               "problems": ["private store: down"]})
        );

        let behind = Readiness::new(true, false, true, vec!["index: behind".to_owned()]);
        let (st, body) = get(behind.clone(), "/readyz").await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["index"], false);
        assert_eq!(body["problems"][0], "index: behind");

        let (st, _) = get(behind, "/healthz").await;
        assert_eq!(st, StatusCode::OK);
    }

    /// FTR-001: the audit detail is reported and never makes the service unready.
    #[tokio::test]
    async fn readyz_reports_audit_detail() {
        let r = Readiness::new(true, true, true, vec![]).with_audit(AuditReadiness::tracing());
        let (st, body) = get(r, "/readyz").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["audit"], serde_json::json!({"sink": "tracing"}));
        let r =
            Readiness::new(true, true, true, vec![]).with_audit(AuditReadiness::s3(false, true));
        let (st, body) = get(r, "/readyz").await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            body["audit"],
            serde_json::json!({"sink": "s3", "accepting": false, "upload_halted": true})
        );
    }
}

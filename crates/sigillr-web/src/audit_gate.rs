//! The audit gate (FTR-001, Q-6): while the audit sink cannot take more events, every request
//! that may change state (anything but GET and HEAD) is answered 503 `audit_unavailable` before
//! any handler runs, so no audited action starts that could not be recorded. Logins (GET with a
//! certificate) and lookups go on.
//!
//! It wraps the whole certificate host, so a route added later is refused by default. Areas that
//! mount state-changing, audited routes on the public host apply [`audit_gate`] themselves; the
//! lookup service never does (its gRPC lookups are POST and must keep answering).

use std::sync::Arc;

use askama::Template;
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use http::{HeaderValue, Method, StatusCode, header};
use sigillr_model::AuditSink;

use crate::auth::RefusalPage;

/// The error code of the refusal.
pub const AUDIT_UNAVAILABLE: &str = "audit_unavailable";

/// The middleware: use with `axum::middleware::from_fn_with_state(sink, audit_gate)`.
pub async fn audit_gate(
    State(sink): State<Arc<dyn AuditSink>>,
    req: Request,
    next: Next,
) -> Response {
    if req.method() == Method::GET || req.method() == Method::HEAD || sink.accepting() {
        return next.run(req).await;
    }
    let json = [header::ACCEPT, header::CONTENT_TYPE].iter().any(|h| {
        req.headers()
            .get(h)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("application/json"))
    });
    refusal(json)
}

/// 503 `audit_unavailable`, as JSON or as the refusal page, with `Retry-After: 60`.
fn refusal(json: bool) -> Response {
    let status = StatusCode::SERVICE_UNAVAILABLE;
    let mut res = if json {
        (
            status,
            axum::Json(serde_json::json!({ "error": AUDIT_UNAVAILABLE })),
        )
            .into_response()
    } else {
        let page = RefusalPage {
            title: "Service unavailable",
            reason: "This site cannot record changes right now, so it is not making any.",
            next: "Try again in a few minutes. Signing in and looking up keys still work.",
            link: None,
        };
        match crate::pages::render_html(&page) {
            Ok(html) => (status, Html(html)).into_response(),
            Err(_) => (status, AUDIT_UNAVAILABLE).into_response(),
        }
    };
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::routing::get;
    use sigillr_model::AuditEvent;
    use tower::ServiceExt;

    use super::*;

    struct Switch(AtomicBool);

    impl AuditSink for Switch {
        fn emit(&self, _: AuditEvent) {}
        fn accepting(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }

    async fn call(app: &Router, method: Method, json: bool) -> (StatusCode, String) {
        let mut req = Request::builder().method(method).uri("/x");
        if json {
            req = req.header(header::ACCEPT, "application/json");
        }
        let res = app
            .clone()
            .oneshot(req.body(Body::empty()).expect("request"))
            .await
            .expect("response");
        let status = res.status();
        let body = to_bytes(res.into_body(), 1 << 20).await.expect("body");
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// Q-6: while the sink is not accepting, POST is refused 503 `audit_unavailable` (JSON and
    /// page) and GET still answers; once it accepts, POST goes through.
    #[tokio::test]
    async fn refuses_state_changes_while_not_accepting() {
        let sink = Arc::new(Switch(AtomicBool::new(false)));
        let dyn_sink: Arc<dyn AuditSink> = sink.clone();
        let app = Router::new()
            .route("/x", get(|| async { "got" }).post(|| async { "posted" }))
            .layer(axum::middleware::from_fn_with_state(dyn_sink, audit_gate));

        let (st, body) = call(&app, Method::POST, true).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, r#"{"error":"audit_unavailable"}"#);
        let (st, body) = call(&app, Method::POST, false).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains("cannot record changes"), "{body}");
        assert_eq!(call(&app, Method::GET, false).await.0, StatusCode::OK);

        sink.0.store(true, Ordering::SeqCst);
        assert_eq!(
            call(&app, Method::POST, false).await,
            (StatusCode::OK, "posted".to_owned())
        );
    }
}

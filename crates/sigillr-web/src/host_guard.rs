//! The second guard of the two-host split: a request whose `Host` (or `:authority`) is not the
//! host of its connection's role gets `421 Misdirected Request`, and browsers retry on a fresh
//! connection. The first guard is that each host has its own server certificate, so HTTP/2 never
//! coalesces one name onto the other's connection.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};

use crate::conn::ConnInfo;

/// axum middleware (`axum::middleware::from_fn(host_guard)`). A request without [`ConnInfo`]
/// (one that did not come through the listener) is refused too.
pub async fn host_guard(req: Request, next: Next) -> Response {
    let Some(info) = req.extensions().get::<ConnInfo>() else {
        return misdirected();
    };
    let Some(expected) = info.host.as_deref() else {
        return next.run(req).await;
    };
    let authority = req
        .uri()
        .authority()
        .map(|a| a.as_str().to_owned())
        .or_else(|| {
            req.headers()
                .get(header::HOST)
                .and_then(|h| h.to_str().ok())
                .map(str::to_owned)
        });
    match authority {
        Some(a) if host_matches(expected, &a) => next.run(req).await,
        _ => misdirected(),
    }
}

fn misdirected() -> Response {
    (StatusCode::MISDIRECTED_REQUEST, "misdirected request\n").into_response()
}

/// True when `authority` (`host` or `host:port`, case-insensitive) names `expected`.
pub fn host_matches(expected: &str, authority: &str) -> bool {
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    };
    host.eq_ignore_ascii_case(expected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matches_ignores_port_and_case() {
        assert!(host_matches("login.sigillr.test", "login.sigillr.test"));
        assert!(host_matches(
            "login.sigillr.test",
            "LOGIN.sigillr.test:8443"
        ));
        assert!(!host_matches("login.sigillr.test", "sigillr.test"));
        assert!(!host_matches(
            "login.sigillr.test",
            "login.sigillr.test.evil:443"
        ));
        assert!(!host_matches("sigillr.test", ""));
    }
}

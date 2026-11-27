//! `GET /registry.git/...`: git's dumb-HTTP files of the registry, read-only, so anyone can
//! `git clone` it from the service on its one port. The file is chosen by
//! [`sigillr_store::publish::Target::parse`] from the validated path, never by joining the URL
//! to a directory; every other path is 404 and only `GET` and `HEAD` are accepted.

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderValue, StatusCode, header};
use sigillr_store::Reader;
use sigillr_store::publish::{Published, Target};

/// The route, mounted at `/registry.git/{*rest}`; it needs only the registry reader.
pub fn router(reader: Reader) -> Router {
    Router::new()
        .route("/registry.git/{*rest}", get(serve))
        .with_state(Published::new(reader))
}

async fn serve(State(p): State<Published>, Path(rest): Path<String>) -> Response {
    let Some(target) = Target::parse(&rest) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let immutable = target.immutable();
    let read = tokio::task::spawn_blocking(move || p.read(&target)).await;
    match read {
        Ok(Ok(Some(bytes))) => {
            let cache = if immutable {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache"
            };
            let mut r = bytes.into_response();
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            r.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
            r
        }
        Ok(Ok(None)) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "registry.git read failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

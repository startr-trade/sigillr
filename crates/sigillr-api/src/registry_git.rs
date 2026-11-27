//! `GET /registry.git/...`: git's dumb-HTTP files of the registry, read-only, so anyone can
//! `git clone` it from the service on its one port. The file is chosen by
//! [`sigillr_store::publish::Target::parse`] from the validated path, never by joining the URL
//! to a directory; every other path is 404 and only `GET` and `HEAD` are accepted.

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use http::{HeaderValue, Method, StatusCode, header};
use sigillr_store::Reader;
use sigillr_store::publish::{Published, Served, Target};
use tokio_util::io::ReaderStream;

/// The route, mounted at `/registry.git/{*rest}`; it needs only the registry reader.
pub fn router(reader: Reader) -> Router {
    Router::new()
        .route("/registry.git/{*rest}", get(serve))
        .with_state(Published::new(reader))
}

/// Bytes per read when streaming a file: the most memory one request holds for its body.
pub const STREAM_BUFFER: usize = 64 * 1024;

async fn serve(State(p): State<Published>, method: Method, Path(rest): Path<String>) -> Response {
    let Some(target) = Target::parse(&rest) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let immutable = target.immutable();
    let opened = tokio::task::spawn_blocking(move || p.open(&target)).await;
    let (body, len) = match opened {
        Ok(Ok(Some(Served::Bytes(b)))) => {
            let n = b.len() as u64;
            (Body::from(b), n)
        }
        Ok(Ok(Some(Served::File { file, len }))) => {
            if method == Method::HEAD {
                // Length from the metadata only: the handle is dropped unread.
                drop(file);
                (Body::empty(), len)
            } else {
                let stream =
                    ReaderStream::with_capacity(tokio::fs::File::from_std(file), STREAM_BUFFER);
                (Body::from_stream(stream), len)
            }
        }
        Ok(Ok(None)) => return StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "registry.git read failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let cache = if immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let mut r = body.into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    r
}

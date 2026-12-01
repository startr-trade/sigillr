//! Test support (feature `testing`, turned on only by dev-dependencies): [`LookupServer`], the
//! lookup router served over plain HTTP on a loopback port, for clients' tests (FTR-004).

use std::net::TcpListener as StdListener;
use std::thread::JoinHandle;

use axum::response::{IntoResponse, Response};
use http::{StatusCode, header};
use tokio::sync::oneshot;

pub use crate::instance::NoInstance;
use crate::{ApiState, router};

/// [`router`] on `127.0.0.1:<free port>`, run by its own tokio runtime on its own thread.
/// Every path the router does not route answers `302 Found` (to `/`), so a client's test can
/// check that it does not follow redirects. Dropping it shuts the server down gracefully and
/// joins the thread.
#[derive(Debug)]
pub struct LookupServer {
    /// `http://127.0.0.1:<port>`, with no trailing `/`.
    pub url: String,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

async fn redirect() -> Response {
    (StatusCode::FOUND, [(header::LOCATION, "/")]).into_response()
}

impl LookupServer {
    /// Binds `127.0.0.1:0` and starts serving `router(state)`.
    ///
    /// # Panics
    /// If the port cannot be bound or the runtime cannot be built: both are test-setup failures.
    pub fn start(state: ApiState) -> LookupServer {
        let listener = StdListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        listener
            .set_nonblocking(true)
            .expect("non-blocking listener");
        let addr = listener.local_addr().expect("local address");
        let app = router(state).fallback(redirect);
        let (tx, rx) = oneshot::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("lookup-server".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                rt.block_on(async move {
                    let listener =
                        tokio::net::TcpListener::from_std(listener).expect("tokio listener");
                    axum::serve(listener, app)
                        .with_graceful_shutdown(async {
                            let _ = rx.await;
                        })
                        .await
                        .expect("serve");
                });
            })
            .expect("spawn the server thread");
        LookupServer {
            url: format!("http://{addr}"),
            shutdown: Some(tx),
            thread: Some(thread),
        }
    }
}

impl Drop for LookupServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

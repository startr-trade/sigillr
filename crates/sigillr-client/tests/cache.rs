//! Builder, cache and lookup tests with a fake transport and clock: no network.
#![allow(dead_code, unused_imports)] // the fakes serve the lookup tests (T3)

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sigillr_client::{
    Client, Clock, ConfigError, HttpResponse, Transport, TransportError, TransportErrorKind,
};
use time::OffsetDateTime;

const INSTANCE: &str = "https://sigillr.provr.dev";

/// A transport that records every URL and plays back canned results, repeating the last.
#[derive(Default)]
struct FakeTransport {
    calls: Mutex<Vec<String>>,
    replies: Mutex<VecDeque<Result<HttpResponse, TransportError>>>,
    last: Mutex<Option<Result<HttpResponse, TransportError>>>,
}

impl FakeTransport {
    fn new() -> Arc<Self> {
        Arc::new(FakeTransport::default())
    }

    fn push(&self, r: Result<HttpResponse, TransportError>) {
        self.replies.lock().unwrap().push_back(r);
    }

    fn calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl Transport for FakeTransport {
    fn get(
        &self,
        url: &str,
        _timeout: Duration,
        _max_body: usize,
    ) -> Result<HttpResponse, TransportError> {
        self.calls.lock().unwrap().push(url.to_owned());
        let next = self.replies.lock().unwrap().pop_front();
        let mut last = self.last.lock().unwrap();
        if let Some(r) = next {
            *last = Some(r);
        }
        last.clone().expect("a canned reply")
    }
}

/// A clock that moves only when told.
struct FakeClock {
    now: Mutex<Duration>,
}

impl FakeClock {
    fn new() -> Arc<Self> {
        Arc::new(FakeClock {
            now: Mutex::new(Duration::from_secs(1000)),
        })
    }

    fn advance(&self, d: Duration) {
        *self.now.lock().unwrap() += d;
    }
}

impl Clock for FakeClock {
    fn monotonic(&self) -> Duration {
        *self.now.lock().unwrap()
    }

    fn now_utc(&self) -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + *self.now.lock().unwrap()
    }
}

#[test]
fn client_rejects_plain_http_except_loopback() {
    let build = |instance: &str, online: Option<&str>, mirror: Option<&str>| {
        let mut b = Client::builder(instance).transport(FakeTransport::new());
        if let Some(o) = online {
            b = b.online(o);
        }
        if let Some(m) = mirror {
            b = b.mirror(m);
        }
        b.build()
    };

    // https anywhere, http on loopback only.
    assert!(build(INSTANCE, None, None).is_ok());
    assert!(build(INSTANCE, Some("https://lookup.example/prefix/"), None).is_ok());
    for ok in [
        "http://localhost:8080",
        "http://127.0.0.1:1234/",
        "http://[::1]:9",
    ] {
        assert!(build(INSTANCE, None, Some(ok)).is_ok(), "{ok} is loopback");
        assert!(build(ok, None, None).is_ok(), "{ok} as instance");
    }
    for insecure in [
        "http://sigillr.provr.dev",
        "http://10.0.0.1",
        "http://localhost.example.com",
        "ftp://127.0.0.1",
    ] {
        assert!(
            matches!(
                build(INSTANCE, Some(insecure), None),
                Err(ConfigError::InsecureUrl { .. })
            ),
            "{insecure} is refused"
        );
        assert!(
            matches!(
                build(INSTANCE, None, Some(insecure)),
                Err(ConfigError::InsecureUrl { .. })
            ),
            "{insecure} is refused as a mirror"
        );
    }
    assert!(matches!(
        build("http://sigillr.provr.dev", None, None),
        Err(ConfigError::InsecureUrl { .. })
    ));
    for bad in ["", "not a url", "/v1/keys", "sigillr.provr.dev", "https://"] {
        assert!(
            matches!(
                build(INSTANCE, Some(bad), None),
                Err(ConfigError::BadUrl { .. })
            ),
            "{bad:?} is a bad URL"
        );
    }

    // PEM roots: none, or garbage, is refused.
    assert!(matches!(
        Client::builder(INSTANCE).add_root_certificates_pem(b"no pem here"),
        Err(ConfigError::BadRootCertificate(_))
    ));
}

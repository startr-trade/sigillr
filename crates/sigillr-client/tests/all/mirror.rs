//! The client against a mirror as built (FTR-002 R-7): the lookup router over a registry
//! snapshot (`SnapshotSource`), served on a loopback port by `LookupServer`. The online URL is a
//! listener that must see no connection.

use std::net::TcpListener;
use std::sync::Arc;

use sigillr_api::testing::LookupServer;
use sigillr_api::{ApiState, SnapshotSource};
use sigillr_client::{Client, Error, Source};
use sigillr_model::{FixedClock, Kind, Pseudonym, UserId};
use sigillr_store::{Reader, Register};
use sigillr_testkit::keys::{Alg, new_key};
use sigillr_testkit::{TEST_ORIGIN, TempRegistry};
use time::OffsetDateTime;

fn now() -> OffsetDateTime {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("whole seconds")
}

/// A mirror over `reader` that last synced `synced_at`, with the clock at `now`.
fn mirror(reader: &Reader, now: OffsetDateTime, synced_at: OffsetDateTime) -> LookupServer {
    LookupServer::start(ApiState::new(
        Arc::new(SnapshotSource::for_tests(
            reader.clone(),
            FixedClock::new(now),
            "https://upstream.test/registry.git",
            synced_at,
        )),
        reader.clone(),
        Arc::new(sigillr_api::health::AlwaysReady),
    ))
}

/// A listener standing for the online service: nothing may connect to it.
fn online() -> (TcpListener, String) {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.set_nonblocking(true).expect("non-blocking");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    (l, url)
}

fn assert_never_contacted(l: &TcpListener) {
    assert!(
        matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the online service was contacted"
    );
}

fn registry() -> (TempRegistry, String) {
    let tr = TempRegistry::new();
    let key = new_key(Alg::P256, now());
    let fp = format!("sha256:{}", key.fingerprint.hex());
    tr.registry()
        .register(
            Register {
                user_id: UserId::from_registry("alice").expect("user_id"),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Alice").expect("pseudonym")),
                tags: Vec::new(),
                key,
                notice_version: None,
                binding_until: None,
            },
            now(),
        )
        .expect("register");
    (tr, fp)
}

/// R-7: a client set to a mirror reads both lookups from it, marked as a mirror's answers with
/// the mirror block, and never contacts the online service; a stale mirror's answer is
/// returned marked stale, or refused when the caller asks for that.
#[test]
fn client_reads_from_mirror() {
    let (tr, fp) = registry();
    let reader = tr.registry().reader().clone();
    let head = reader.head().expect("head").to_string();
    let (l, online_url) = online();

    let server = mirror(&reader, now(), now());
    let client = Client::builder(TEST_ORIGIN)
        .online(&online_url)
        .mirror(&server.url)
        .build()
        .expect("client");
    let a = client.key(&fp).expect("key lookup");
    assert_eq!(a.source, Source::Mirror);
    let k = a.found().expect("found");
    assert_eq!(k.user_id, "alice");
    assert_eq!(k.registry_commit, head);
    let m = k.mirror.as_ref().expect("the mirror block");
    assert_eq!(m.upstream, "https://upstream.test/registry.git");
    assert!(!m.stale);
    let i = client.identity("alice").expect("identity lookup");
    assert_eq!(i.source, Source::Mirror);
    assert!(i.found().expect("found").mirror.is_some());
    drop(client);
    drop(server);

    let synced = now() - time::Duration::hours(25);
    let stale = mirror(&reader, now(), synced);
    let accepting = Client::builder(TEST_ORIGIN)
        .online(&online_url)
        .mirror(&stale.url)
        .build()
        .expect("client");
    let a = accepting.key(&fp).expect("a stale answer is returned");
    assert!(
        a.found()
            .and_then(|k| k.mirror.as_ref())
            .expect("block")
            .stale
    );
    let refusing = Client::builder(TEST_ORIGIN)
        .online(&online_url)
        .mirror(&stale.url)
        .accept_stale_mirror(false)
        .build()
        .expect("client");
    assert!(matches!(refusing.key(&fp), Err(Error::MirrorStale { .. })));
    assert_never_contacted(&l);
}

/// A server that answers every request with `302 Found` to `to`, on its own thread.
fn redirecting(to: String) -> String {
    use std::io::{Read, Write};
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut c) = conn else { return };
            let mut buf = [0u8; 4096];
            let mut seen = Vec::new();
            while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                match c.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                }
            }
            let _ = write!(
                c,
                "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    url
}

/// R-7: a mirror that redirects is an error, not a hop: the client follows no redirect, not
/// even to the online service.
#[test]
fn client_does_not_follow_redirects() {
    let (_tr, fp) = registry();
    let (l, online_url) = online();
    let mirror_url = redirecting(format!("{online_url}/v1/keys/{fp}"));
    let client = Client::builder(TEST_ORIGIN)
        .online(&online_url)
        .mirror(&mirror_url)
        .build()
        .expect("client");
    let err = client.key(&fp).expect_err("a redirect is not followed");
    let text = err.to_string();
    assert!(text.contains("redirect") || text.contains("302"), "{text}");
    assert_never_contacted(&l);
}

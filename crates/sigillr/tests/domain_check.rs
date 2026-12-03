//! FTR-030 R-4: the domain checker's outbound safety, against a loopback listener on port 0
//! (no external network): private addresses refused before any connection, no redirect
//! followed, the body capped, a time limit, and only the fixed path requested.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sigillr::domain_check::{DomainCheckSettings, NetDomainChecker};
use sigillr_account::domain_proof::{CheckFault, DomainChecker};
use std::io::{Read, Write};
use std::net::TcpListener;

/// What the test server answers each request with: `None` never answers.
type Answer = Option<Vec<u8>>;

/// A loopback HTTP server counting connections and recording request lines.
struct Server {
    port: u16,
    connections: Arc<AtomicUsize>,
    lines: Arc<Mutex<Vec<String>>>,
}

/// Serves on a thread of its own (std's blocking sockets, so the test needs no runtime
/// feature beyond the client's).
async fn server(answer: Answer) -> Server {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let connections = Arc::new(AtomicUsize::new(0));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (c, l) = (Arc::clone(&connections), Arc::clone(&lines));
    std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { return };
            c.fetch_add(1, Ordering::SeqCst);
            let (l, answer) = (Arc::clone(&l), answer.clone());
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                l.lock()
                    .unwrap()
                    .push(text.lines().next().unwrap_or_default().to_owned());
                match answer {
                    Some(bytes) => {
                        let _ = sock.write_all(&bytes);
                        let _ = sock.shutdown(std::net::Shutdown::Write);
                    }
                    None => std::thread::sleep(Duration::from_secs(30)),
                }
            });
        }
    });
    Server {
        port,
        connections,
        lines,
    }
}

fn response(status: &str, headers: &str, body: &[u8]) -> Answer {
    let mut out = format!(
        "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    Some(out)
}

fn checker(s: &Server, allow_private: bool, hosts: &[(&str, IpAddr)]) -> NetDomainChecker {
    NetDomainChecker::new(&DomainCheckSettings {
        allow_private,
        timeout: Duration::from_millis(500),
        port: Some(s.port),
        hosts: hosts.iter().map(|(n, ip)| ((*n).to_owned(), *ip)).collect(),
        name_servers: None,
    })
    .expect("checker")
}

const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// R-4: names resolving to loopback, private, link-local (metadata) and IPv6 loopback
/// addresses are refused with no connection made.
#[tokio::test]
async fn domain_check_refuses_private_addresses() {
    let s = server(response("200 OK", "", b"sigillr-verify=x")).await;
    let hosts = [
        ("loopback.example", LOOPBACK),
        ("private.example", IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
        (
            "metadata.example",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ),
        ("v6.example", IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ];
    let c = checker(&s, false, &hosts);
    for (name, _) in hosts {
        assert_eq!(c.well_known(name).await, Err(CheckFault::Refused), "{name}");
    }
    assert_eq!(
        s.connections.load(Ordering::SeqCst),
        0,
        "no connection made"
    );
}

/// R-4: a redirect is not followed: the answer is `Refused` and its target never requested.
#[tokio::test]
async fn domain_check_does_not_follow_redirects() {
    let s = server(None).await;
    let target = format!("http://site.localhost:{}/elsewhere", s.port);
    let s2 = server(response(
        "302 Found",
        &format!("location: {target}\r\n"),
        b"",
    ))
    .await;
    let c = checker(&s2, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(
        c.well_known("site.localhost").await,
        Err(CheckFault::Refused)
    );
    assert_eq!(s2.connections.load(Ordering::SeqCst), 1);
    assert_eq!(
        s.connections.load(Ordering::SeqCst),
        0,
        "target never requested"
    );
    assert_eq!(
        s2.lines.lock().unwrap().as_slice(),
        ["GET /.well-known/sigillr-verify.txt HTTP/1.1"]
    );
}

/// R-4: a body over 512 bytes is `TooLarge`; one within the cap is read.
#[tokio::test]
async fn domain_check_caps_the_body() {
    let s = server(response("200 OK", "", &[b'a'; 10 * 1024])).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(
        c.well_known("site.localhost").await,
        Err(CheckFault::TooLarge)
    );

    // No length given: the read stops past the cap.
    let mut raw = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_vec();
    raw.extend_from_slice(&[b'a'; 10 * 1024]);
    let s = server(Some(raw)).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(
        c.well_known("site.localhost").await,
        Err(CheckFault::TooLarge)
    );

    let s = server(response("200 OK", "", &[b'a'; 512])).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(c.well_known("site.localhost").await, Ok(vec![b'a'; 512]));
}

/// R-4: a server that never answers gives `Timeout` within the limit.
#[tokio::test]
async fn domain_check_times_out() {
    let s = server(None).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    let started = Instant::now();
    assert_eq!(
        c.well_known("site.localhost").await,
        Err(CheckFault::Timeout)
    );
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "{:?}",
        started.elapsed()
    );
}

/// R-4: the request is `GET /.well-known/sigillr-verify.txt` and nothing from the domain string
/// reaches the path; 404 is `NotFound`, another status `Refused`.
#[tokio::test]
async fn domain_check_fetches_only_the_fixed_path() {
    let s = server(response("200 OK", "", b"sigillr-verify=abc\n")).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(
        c.well_known("site.localhost").await,
        Ok(b"sigillr-verify=abc\n".to_vec())
    );
    for bad in [
        "site.localhost/other",
        "site.localhost?x=1",
        "site.localhost#x",
        "user@site.localhost",
        "site.localhost:1",
        "",
    ] {
        assert_eq!(c.well_known(bad).await, Err(CheckFault::Refused), "{bad:?}");
    }
    assert_eq!(s.connections.load(Ordering::SeqCst), 1);
    assert_eq!(
        s.lines.lock().unwrap().as_slice(),
        ["GET /.well-known/sigillr-verify.txt HTTP/1.1"]
    );

    let s = server(response("404 Not Found", "", b"")).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(
        c.well_known("site.localhost").await,
        Err(CheckFault::NotFound)
    );
    let s = server(response("500 Internal Server Error", "", b"")).await;
    let c = checker(&s, true, &[("site.localhost", LOOPBACK)]);
    assert_eq!(
        c.well_known("site.localhost").await,
        Err(CheckFault::Refused)
    );
}

//! `sigillr healthcheck` against a closed port and a local TLS stub (one host, and two hosts).

use rustls::pki_types::pem::PemObject;
use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;

fn healthcheck(addr: std::net::SocketAddr) -> std::process::Output {
    Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args([
        "healthcheck",
        "--timeout-secs",
        "3",
        "--addr",
        &addr.to_string(),
    ])
    .env_remove("SIGILLR_HEALTHCHECK_ADDR")
    .env_remove("SIGILLR_PUBLIC_ORIGIN")
    .output()
    .expect("sigillr binary runs")
}

/// R-1: no listener on the port gives exit 1 within the timeout.
#[test]
fn healthcheck_exits_nonzero_when_not_ready() {
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let start = std::time::Instant::now();
    let out = healthcheck(addr);
    assert_eq!(out.status.code(), Some(1));
    assert!(start.elapsed().as_secs() <= 4, "took too long");
    assert!(String::from_utf8_lossy(&out.stderr).contains("refused"));
}

fn self_signed(dir: &std::path::Path) -> (Vec<u8>, Vec<u8>) {
    let (k, c) = (dir.join("k.pem"), dir.join("c.pem"));
    let ok = run_tool(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
            ])
            .args(["-nodes", "-days", "1", "-subj", "/CN=localhost", "-keyout"])
            .arg(&k)
            .arg("-out")
            .arg(&c),
        TOOL_TIMEOUT,
    )
    .expect("openssl runs")
    .status
    .success();
    assert!(ok, "openssl could not make a certificate");
    (std::fs::read(c).unwrap(), std::fs::read(k).unwrap())
}

fn server_config(tag: &str) -> Arc<rustls::ServerConfig> {
    let dir = std::env::temp_dir().join(format!("sigillr-hc-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = self_signed(&dir);
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    Arc::new(cfg)
}

/// A two-host stub: `/readyz` answers 200 only when both the TLS server name and the `Host` are
/// `public` (as the server's host guard does), and 421 otherwise.
fn two_host_stub(public: &'static str) -> std::net::SocketAddr {
    let cfg = server_config("two-host");
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for tcp in l.incoming().flatten() {
            let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 512];
            let n = tls.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let sni_ok = tls.conn.server_name() == Some(public);
            let host_ok = req
                .lines()
                .any(|l| l.eq_ignore_ascii_case(&format!("host: {public}")));
            let status = if sni_ok && host_ok {
                "200 OK"
            } else {
                "421 Misdirected Request"
            };
            let _ = write!(
                tls,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    addr
}

/// FEAT-023 T18: on a two-host instance the probe names the host of `SIGILLR_PUBLIC_ORIGIN` (TLS
/// server name and `Host`) and passes; without the setting it names `localhost` and gets 421.
#[test]
fn healthcheck_names_the_public_host() {
    let addr = two_host_stub("sigillr.test");
    let run = |origin: Option<&str>| {
        let mut c = Command::new(sigillr_testkit::bin_exe(
            "sigillr",
            env!("CARGO_BIN_EXE_sigillr"),
        ));
        c.args([
            "healthcheck",
            "--timeout-secs",
            "3",
            "--addr",
            &addr.to_string(),
        ])
        .env_remove("SIGILLR_HEALTHCHECK_ADDR")
        .env_remove("SIGILLR_PUBLIC_ORIGIN");
        if let Some(o) = origin {
            c.env("SIGILLR_PUBLIC_ORIGIN", o);
        }
        c.output().expect("sigillr binary runs")
    };
    let ok = run(Some("https://sigillr.test:8443"));
    assert_eq!(
        ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let other = run(None);
    assert_eq!(other.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&other.stderr).contains("421"));
}

fn stub(status: &'static str) -> std::net::SocketAddr {
    let dir = std::env::temp_dir().join(format!("sigillr-hc-{}-{status}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert, key) = self_signed(&dir);
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&cert)
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key).unwrap();
    let cfg = rustls::ServerConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let cfg = Arc::new(cfg);
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for tcp in l.incoming().flatten() {
            let conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let mut buf = [0u8; 512];
            let n = tls.read(&mut buf).unwrap_or(0);
            if String::from_utf8_lossy(&buf[..n]).starts_with("GET /readyz ") {
                let _ = write!(
                    tls,
                    "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        }
    });
    addr
}

/// R-1: a local TLS stub answering 200 on `/readyz` gives exit 0.
#[test]
fn healthcheck_exits_zero_on_ready() {
    let out = healthcheck(stub("200 OK"));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A non-200 answer is not ready.
#[test]
fn healthcheck_exits_nonzero_on_unready_status() {
    let out = healthcheck(stub("503 Service Unavailable"));
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("503"));
}

/// Runs `healthcheck --live` against a closed port, with `tmp` as the temporary directory the
/// start file is read from.
fn live_check(tmp: &std::path::Path, extra: &[&str]) -> std::process::Output {
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    Command::new(sigillr_testkit::bin_exe(
        "sigillr",
        env!("CARGO_BIN_EXE_sigillr"),
    ))
    .args(["healthcheck", "--live", "--timeout-secs", "3", "--addr"])
    .arg(addr.to_string())
    .args(extra)
    .env_remove("SIGILLR_HEALTHCHECK_ADDR")
    .env_remove("SIGILLR_PUBLIC_ORIGIN")
    .env("TMPDIR", tmp)
    .env("TMP", tmp)
    .env("TEMP", tmp)
    .output()
    .expect("sigillr binary runs")
}

fn write_start_file(tmp: &std::path::Path, moved_secs_ago: u64) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let record = sigillr::start_progress::StartRecord {
        phase: "index".into(),
        done: 40,
        total: 100,
        moved_at: now - moved_secs_ago,
        written_at: now,
    };
    std::fs::write(
        tmp.join(sigillr::start_progress::START_FILE),
        serde_json::to_string(&record).unwrap(),
    )
    .unwrap();
}

/// FTR-024 R-3: not ready, but the start file shows the count moved just now: exit 0, naming
/// the phase and the count.
#[test]
fn live_check_passes_while_progress_moves() {
    let tmp = tempfile::tempdir().unwrap();
    write_start_file(tmp.path(), 0);
    let out = live_check(tmp.path(), &[]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("starting (index 40/100)"));
    // without --live the same state is not ready
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    assert_eq!(healthcheck(addr).status.code(), Some(1));
}

/// FTR-024 R-3: the count moved 200 seconds ago: exit 1 naming the stall, and exit 0 again with
/// a longer window; no start file: exit 1.
#[test]
fn live_check_fails_on_stalled_progress() {
    let tmp = tempfile::tempdir().unwrap();
    let none = live_check(tmp.path(), &[]);
    assert_eq!(none.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&none.stderr).contains("no start in progress"));
    write_start_file(tmp.path(), 200);
    let stalled = live_check(tmp.path(), &[]);
    assert_eq!(stalled.status.code(), Some(1), "{stalled:?}");
    let said = String::from_utf8_lossy(&stalled.stderr);
    assert!(said.contains("start stalled (index 40/100"), "{said}");
    let longer = live_check(tmp.path(), &["--stall-secs", "300"]);
    assert_eq!(longer.status.code(), Some(0), "{longer:?}");
}

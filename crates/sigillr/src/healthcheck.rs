//! `sigillr healthcheck`: the probe for an image with no `curl`. It asks the local process for
//! `/readyz` over TLS and exits 0 only on a 200.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

/// Port used when `SIGILLR_LISTEN` is unset or has no readable port.
const DEFAULT_PORT: u16 = 8443;

#[derive(clap::Args)]
pub struct HealthcheckArgs {
    /// Address of the service; default is 127.0.0.1 on the port of SIGILLR_LISTEN
    #[arg(long, env = "SIGILLR_HEALTHCHECK_ADDR")]
    pub addr: Option<SocketAddr>,
    /// Seconds before giving up
    #[arg(long, default_value_t = 3)]
    pub timeout_secs: u64,
}

/// Accepts any server certificate: the probe only ever talks to the local process.
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The port named by a `SIGILLR_LISTEN` value such as `0.0.0.0:8443` or `:8443`.
fn port_of(listen: &str) -> Option<u16> {
    listen.rsplit(':').next()?.trim().parse().ok()
}

fn target(args: &HealthcheckArgs) -> SocketAddr {
    args.addr.unwrap_or_else(|| {
        let port = std::env::var("SIGILLR_LISTEN")
            .ok()
            .and_then(|v| port_of(&v))
            .unwrap_or(DEFAULT_PORT);
        SocketAddr::from(([127, 0, 0, 1], port))
    })
}

fn probe(addr: SocketAddr, timeout: Duration) -> Result<(), String> {
    let tcp = TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("refused: {e}"))?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();
    let provider = Arc::new(rustls_graviola::default_provider());
    let config = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("handshake: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let name = ServerName::try_from("localhost").map_err(|e| format!("handshake: {e}"))?;
    let conn =
        ClientConnection::new(Arc::new(config), name).map_err(|e| format!("handshake: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("handshake: {e}"))?;
    let mut buf = [0u8; 64];
    let mut got = 0;
    while got < 12 {
        match tls.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            // A peer that closes without close_notify still gave us the status line.
            Err(e) if got > 0 && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("handshake: {e}")),
        }
    }
    let head = String::from_utf8_lossy(&buf[..got]);
    let status = head.split_whitespace().nth(1).unwrap_or("none");
    if status == "200" {
        Ok(())
    } else {
        Err(format!("status: {status}"))
    }
}

pub fn run(args: &HealthcheckArgs) -> ExitCode {
    match probe(target(args), Duration::from_secs(args.timeout_secs.max(1))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("sigillr healthcheck: not ready ({why})");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::port_of;

    #[test]
    fn port_is_read_from_a_listen_value() {
        assert_eq!(port_of("0.0.0.0:9000"), Some(9000));
        assert_eq!(port_of(":8443"), Some(8443));
        assert_eq!(port_of("nonsense"), None);
    }
}

//! The destination rule for client-registered addresses the provider calls (FEAT-028's
//! back-channel logout URIs), and the HTTP client that enforces it at connect time.
//!
//! [`check_uri`] is the static rule, applied at registration and before each delivery: `https`
//! with a host; `http` only to a loopback host and only when private targets are allowed (tests
//! and kind); an address literal must pass FEAT-017's address guard. [`http_client`] resolves
//! every name through that same guard (`sigillr_pki::revocation::fetch::GuardedResolver`), so
//! the connection goes to a checked address and a name that resolves only to loopback, private,
//! link-local, unique-local, unspecified or metadata addresses is refused; it never follows a
//! redirect and keeps no cookies.

use std::net::IpAddr;
use std::sync::Arc;

use sigillr_pki::revocation::fetch::GuardedResolver;
use url::{Host, Url};

use crate::logout::LogoutConfig;

/// Why a destination was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SsrfError {
    /// Not `https` (or `http` to loopback when private targets are allowed).
    #[error("must be https{}", if *.0 { " (or http to a loopback host)" } else { "" })]
    Scheme(bool),
    /// No host.
    #[error("has no host")]
    NoHost,
    /// The host is an address the guard refuses.
    #[error("names an internal address")]
    PrivateAddress,
}

/// Whether `url`'s host is a loopback name or address.
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(v4)) => v4.is_loopback(),
        Some(Host::Ipv6(v6)) => IpAddr::V6(v6).is_loopback(),
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// The scheme and host rules for a destination; `allow_private` admits internal addresses and
/// loopback `http` (tests and kind only).
pub fn check_uri(uri: &Url, allow_private: bool) -> Result<(), SsrfError> {
    if uri.host().is_none() {
        return Err(SsrfError::NoHost);
    }
    match uri.scheme() {
        "https" => {}
        "http" if allow_private && is_loopback_host(uri) => {}
        _ => return Err(SsrfError::Scheme(allow_private)),
    }
    if GuardedResolver::new(allow_private).allows_literal(uri) == Some(false) {
        return Err(SsrfError::PrivateAddress);
    }
    Ok(())
}

/// The client logout deliveries use: rustls with sigillr's provider and the system roots, no
/// redirects, no cookies, no proxy, `cfg.timeout` for connect and the whole request, and DNS
/// through the address guard (`cfg.allow_private_targets`).
pub fn http_client(cfg: &LogoutConfig) -> reqwest::Client {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for e in &native.errors {
        tracing::warn!(error = %e, "a system root certificate could not be loaded");
    }
    let (added, _ignored) = roots.add_parsable_certificates(native.certs);
    if added == 0 {
        tracing::warn!("no system root certificates: https logout deliveries will fail");
    }
    let tls = rustls::ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .expect("sigillr's crypto provider supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(GuardedResolver::new(cfg.allow_private_targets)))
        .no_proxy()
        .connect_timeout(cfg.timeout)
        .timeout(cfg.timeout)
        .build()
        .expect("the logout HTTP client builds from a fixed configuration")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn u(s: &str) -> Url {
        s.parse().unwrap()
    }

    /// R-1 support: internal targets are refused by the static rule and, for a name that
    /// resolves to one, at connect time; nothing reaches the listener.
    #[tokio::test]
    async fn ssrf_private_target_refused() {
        for bad in [
            "https://10.0.0.1/logout",
            "https://192.168.1.10/logout",
            "https://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/logout",
            "https://[::1]/logout",
            "https://[fd00::1]/logout",
            "https://0.0.0.0/logout",
        ] {
            assert_eq!(
                check_uri(&u(bad), false),
                Err(SsrfError::PrivateAddress),
                "{bad}"
            );
        }
        for bad in [
            "http://rp.example/logout",
            "http://127.0.0.1:9000/logout",
            "ftp://rp.example/logout",
        ] {
            assert_eq!(
                check_uri(&u(bad), false),
                Err(SsrfError::Scheme(false)),
                "{bad}"
            );
        }
        assert_eq!(
            check_uri(&u("http://rp.example/logout"), true),
            Err(SsrfError::Scheme(true)),
            "http only to loopback, even when private targets are allowed"
        );
        assert_eq!(check_uri(&u("https://rp.example/logout"), false), Ok(()));
        assert_eq!(check_uri(&u("http://127.0.0.1:9000/logout"), true), Ok(()));
        assert_eq!(check_uri(&u("https://10.0.0.1/logout"), true), Ok(()));

        // A name that resolves only to loopback is refused when connecting.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = LogoutConfig {
            timeout: Duration::from_secs(2),
            ..LogoutConfig::default()
        };
        let client = http_client(&cfg);
        let sent = client
            .post(format!("http://localhost:{port}/logout"))
            .body("logout_token=x")
            .send()
            .await;
        assert!(sent.is_err(), "the guard refuses the loopback address");
        let accepted = tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "no connection reached the listener");

        // With private targets allowed (tests and kind), the same name is reached.
        let open = http_client(&LogoutConfig {
            allow_private_targets: true,
            ..cfg
        });
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let resp = open
            .post(format!("http://localhost:{port}/logout"))
            .body("logout_token=x")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 204);
        server.await.unwrap();
    }
}

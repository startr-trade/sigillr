//! `DbTls`, CA loading and the rustls client configuration.

use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::{ClientConfig, RootCertStore};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::error::DbConfigError;

/// How Sigillr reaches one database: verified TLS or none. There is no third value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbTls {
    /// TLS required; the server's certificate must chain to a certificate in `ca_file`, and
    /// its name (or IP address) must match the URL's host (libpq's verify-full).
    VerifyFull { ca_file: PathBuf },
    /// No TLS: for a database on the same node or a network the operator controls.
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbTlsMode {
    VerifyFull,
    Off,
}

impl DbTlsMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            DbTlsMode::VerifyFull => "verify-full",
            DbTlsMode::Off => "off",
        }
    }
}

impl DbTls {
    /// "verify-full" or "off": the setting's own spelling.
    pub fn mode(&self) -> &'static str {
        self.kind().as_str()
    }

    pub(crate) fn kind(&self) -> DbTlsMode {
        match self {
            DbTls::VerifyFull { .. } => DbTlsMode::VerifyFull,
            DbTls::Off => DbTlsMode::Off,
        }
    }

    /// Parses a setting's value: exactly "verify-full" or "off" (case-sensitive).
    pub fn parse_mode(text: &str) -> Result<DbTlsMode, String> {
        match text {
            "verify-full" => Ok(DbTlsMode::VerifyFull),
            "off" => Ok(DbTlsMode::Off),
            other => Err(format!("{other:?} is not verify-full or off")),
        }
    }
}

/// Reads `path` and returns its PEM certificates as a root store. Refuses an unreadable file,
/// a file with no `CERTIFICATE` block, and a block that does not parse as a trust anchor.
pub fn load_ca(path: &Path) -> Result<RootCertStore, DbConfigError> {
    let fail = |reason: String| DbConfigError::CaFile {
        path: path.to_owned(),
        reason,
    };
    let pem = std::fs::read(path).map_err(|e| fail(e.to_string()))?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert = cert.map_err(|e| fail(format!("not a PEM certificate: {e}")))?;
        roots
            .add(cert)
            .map_err(|e| fail(format!("not a CA certificate: {e}")))?;
    }
    if roots.is_empty() {
        return Err(fail("no CERTIFICATE block".to_owned()));
    }
    Ok(roots)
}

/// The TLS connector for verify-full: exactly the CA file's roots, graviola as the provider,
/// rustls's own (webpki) verifier, no client certificate.
pub(crate) fn client_config(ca_file: &Path) -> Result<MakeRustlsConnect, DbConfigError> {
    let roots = load_ca(ca_file)?;
    let cfg = ClientConfig::builder_with_provider(sigillr_pki::provider::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| DbConfigError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(MakeRustlsConnect::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parses_only_verify_full_and_off() {
        assert_eq!(DbTls::parse_mode("verify-full"), Ok(DbTlsMode::VerifyFull));
        assert_eq!(DbTls::parse_mode("off"), Ok(DbTlsMode::Off));
        for bad in [
            "",
            "on",
            "Off",
            "OFF",
            "Verify-Full",
            "verify-ca",
            "require",
            "prefer",
            "disable",
            " off",
            "off ",
        ] {
            assert!(DbTls::parse_mode(bad).is_err(), "{bad:?} must be refused");
        }
        assert_eq!(DbTls::Off.mode(), "off");
        let vf = DbTls::VerifyFull {
            ca_file: PathBuf::from("/ca.crt"),
        };
        assert_eq!(vf.mode(), "verify-full");
    }

    #[test]
    fn load_ca_refuses_empty_and_non_pem() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing.crt");
        assert!(matches!(
            load_ca(&missing),
            Err(DbConfigError::CaFile { .. })
        ));

        let empty = dir.path().join("empty.crt");
        std::fs::write(&empty, b"").expect("write");
        assert!(matches!(load_ca(&empty), Err(DbConfigError::CaFile { .. })));

        let text = dir.path().join("text.crt");
        std::fs::write(&text, b"this is not a certificate\n").expect("write");
        assert!(matches!(load_ca(&text), Err(DbConfigError::CaFile { .. })));

        let key = dir.path().join("key.pem");
        std::fs::write(
            &key,
            b"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n",
        )
        .expect("write");
        assert!(matches!(load_ca(&key), Err(DbConfigError::CaFile { .. })));

        let junk = dir.path().join("junk.crt");
        std::fs::write(
            &junk,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .expect("write");
        assert!(matches!(load_ca(&junk), Err(DbConfigError::CaFile { .. })));
    }
}

//! The test PKI committed under `tests/fixtures/pki/` (made by `scripts/gen-test-pki.sh`): a
//! root and an intermediate CA, the leaves `ca_good`, `ca_revoked` and `ca_unknown`, the
//! self-signed `s1` to `s4`, `s_rsa`, `expired` and `rsa1024`, and the two server certificates.

use std::path::PathBuf;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sigillr_model::Fingerprint;
use sigillr_pki::PresentedChain;
use sigillr_web::CertSession;

/// The fixtures of the test PKI.
pub struct TestCa;

impl TestCa {
    /// The fixture directory.
    pub fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pki")
    }

    /// A file of the fixture directory.
    pub fn path(file: &str) -> PathBuf {
        Self::dir().join(file)
    }

    /// The root CA certificate (PEM), the trust anchor of the server certificates and of the
    /// CA-issued leaves.
    pub fn root_path() -> PathBuf {
        Self::path("root.cert.pem")
    }

    /// The root CA certificate.
    pub fn root() -> CertificateDer<'static> {
        CertificateDer::from_pem_file(Self::root_path()).expect("root fixture")
    }

    /// `name`'s certificate (the leaf only).
    pub fn leaf(name: &str) -> CertificateDer<'static> {
        CertificateDer::from_pem_file(Self::path(&format!("{name}.cert.pem"))).expect("fixture")
    }

    /// `name`'s chain as a client presents it: leaf first, then the intermediate when the
    /// fixture has one (`<name>.chain.pem`).
    pub fn chain(name: &str) -> Vec<CertificateDer<'static>> {
        let chain = Self::path(&format!("{name}.chain.pem"));
        if chain.exists() {
            CertificateDer::pem_file_iter(chain)
                .expect("chain fixture")
                .collect::<Result<_, _>>()
                .expect("chain fixture")
        } else {
            vec![Self::leaf(name)]
        }
    }

    /// `name`'s private key (test-only).
    pub fn key(name: &str) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_file(Self::path(&format!("{name}.test-key.pem"))).expect("key")
    }

    /// `name`'s key fingerprint, as the registry names it.
    pub fn fingerprint(name: &str) -> Fingerprint {
        let chain = PresentedChain {
            leaf: Self::leaf(name),
            intermediates: Vec::new(),
        };
        sigillr_pki::cert::parse_client_cert(&chain)
            .expect("parses")
            .fingerprint
    }

    /// The form-token session of a request presenting `name`.
    pub fn session(name: &str) -> CertSession {
        let chain = PresentedChain {
            leaf: Self::leaf(name),
            intermediates: Vec::new(),
        };
        let cert = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
        CertSession {
            key_fingerprint: cert.fingerprint,
            cert_der_sha256: cert.cert_sha256,
        }
    }

    /// The chain shared, for code that takes it by `Arc`.
    pub fn presented(name: &str) -> Arc<PresentedChain> {
        let mut chain = Self::chain(name).into_iter();
        Arc::new(PresentedChain {
            leaf: chain.next().expect("a leaf"),
            intermediates: chain.collect(),
        })
    }
}

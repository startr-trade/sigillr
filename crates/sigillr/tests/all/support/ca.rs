//! The test PKI committed under `tests/all/fixtures/pki/` (made by `scripts/gen-test-pki.sh`): a
//! root and an intermediate CA, the leaves `ca_good`, `ca_revoked` and `ca_unknown`, the
//! self-signed `s1` to `s4`, `s_rsa`, `expired` and `rsa1024`, and the two server certificates;
//! and FEAT-017's OCSP responses and CRLs, with the responder URLs the CA leaves name; and FTR-012's
//! fixture "public" PKI (`pub_root`, `pub_int`, `pub_server_int`, the `pub_*` leaves) and the
//! operator-CA dual-use leaf `ca_dual`.
//! FTR-013's hold fixtures: the leaf `ca_held` and `ca_held_renewed` (a newer certificate over
//! its key), `ocsp_hold_ca_held.der` (certificateHold), `ocsp_good_ca_held.der` (lifted),
//! `ocsp_revoked_kc_ca_held.der` (keyCompromise), `ocsp_good_ca_held_renewed.der`, and
//! `int_hold.crl` listing `ca_held` on hold; their epoch is [`TestCa::hold_epoch`].
//! FTR-011 adds renewals (a new certificate over the same key, a new serial, a later end):
//! `ca_good_renewed` (int), `ca_good_renewed_int2` (a second intermediate `int2` under the
//! root), `ca_good_renewed_untrusted` (issuer `untrusted_ca`, not accepted),
//! `ca_revoked_renewed` (revoked), `ca_good2` and `ca_good2_renewed` (a second identity's key),
//! `ca_good_ceased` and `ca_good_superseded` (ca_good's key, revoked for cessationOfOperation
//! and superseded), `ocsp_superseded_ca_good.der` (ca_good itself revoked as superseded), `s1_remade` (s1's key,
//! self-signed again), their OCSP responses (`ocsp_good_<leaf>.der`,
//! `ocsp_revoked_ca_revoked_renewed.der`, thisUpdate in `renewal.epoch`) and the CRLs
//! `int_renewal.crl` and `int2.crl`, valid until 2045.

use std::path::PathBuf;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sigillr_account::CheckedCert;
use sigillr_model::Fingerprint;
use sigillr_pki::revocation::fetch::FixtureFetch;
use sigillr_pki::{PresentedChain, TrustAnchors};
use sigillr_web::CertSession;
use time::OffsetDateTime;

/// The fixtures of the test PKI.
pub struct TestCa;

impl TestCa {
    /// The fixture directory.
    pub fn dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/all/fixtures/pki")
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
        let owner = Self::key_owner(name);
        PrivateKeyDer::from_pem_file(Self::path(&format!("{owner}.test-key.pem"))).expect("key")
    }

    /// The fixture whose key file `name` uses: FTR-011's renewed certificates reuse the key of
    /// the certificate they renew, and have no key file of their own.
    fn key_owner(name: &str) -> &str {
        match name {
            "ca_good_renewed"
            | "ca_good_renewed_int2"
            | "ca_good_renewed_untrusted"
            | "ca_good_ceased"
            | "ca_good_superseded" => "ca_good",
            "ca_revoked_renewed" => "ca_revoked",
            "ca_good2_renewed" => "ca_good2",
            "s1_remade" => "s1",
            other => other,
        }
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

    /// The OCSP responder every CA leaf names (AIA).
    pub const OCSP_URL: &'static str = "http://ocsp.sigillr-test.invalid/";
    /// Its host.
    pub const OCSP_HOST: &'static str = "ocsp.sigillr-test.invalid";
    /// The CRL every CA leaf names (CDP).
    pub const CRL_URL: &'static str = "http://crl.sigillr-test.invalid/int.crl";
    /// Its host.
    pub const CRL_HOST: &'static str = "crl.sigillr-test.invalid";

    /// The revocation fixtures' epoch: the OCSP responses' thisUpdate (their nextUpdate is 7
    /// days later).
    pub fn epoch() -> OffsetDateTime {
        let text = std::fs::read_to_string(Self::path("revocation.epoch")).expect("epoch");
        sigillr_model::format::parse_rfc3339(text.trim()).expect("epoch parses")
    }

    /// The hold fixtures' epoch (FTR-013): the hold OCSP responses' thisUpdate (their nextUpdate
    /// is 7 days later). A test using them starts its clock here.
    pub fn hold_epoch() -> OffsetDateTime {
        let text = std::fs::read_to_string(Self::path("hold.epoch")).expect("hold epoch");
        sigillr_model::format::parse_rfc3339(text.trim()).expect("hold epoch parses")
    }

    /// FTR-011: the renewal fixtures' epoch (their OCSP responses' thisUpdate). Both sets of
    /// responses are valid one minute after the later of the two epochs.
    pub fn renewal_epoch() -> OffsetDateTime {
        let text = std::fs::read_to_string(Self::path("renewal.epoch")).expect("renewal epoch");
        let renewal = sigillr_model::format::parse_rfc3339(text.trim()).expect("epoch parses");
        renewal.max(Self::epoch())
    }

    /// FTR-011: [`Self::serve_all`] plus the renewed leaves' own OCSP responses.
    pub fn serve_renewals(fetch: &FixtureFetch) {
        Self::serve_all(fetch);
        for (leaf, file) in [
            ("ca_good_renewed", "ocsp_good_ca_good_renewed.der"),
            ("ca_good_renewed_int2", "ocsp_good_ca_good_renewed_int2.der"),
            ("ca_good2", "ocsp_good_ca_good2.der"),
            ("ca_good2_renewed", "ocsp_good_ca_good2_renewed.der"),
            ("ca_revoked_renewed", "ocsp_revoked_ca_revoked_renewed.der"),
            ("ca_good_ceased", "ocsp_revoked_ca_good_ceased.der"),
            ("ca_good_superseded", "ocsp_revoked_ca_good_superseded.der"),
        ] {
            Self::serve_ocsp(fetch, leaf, file);
        }
    }

    /// The bytes of fixture file `file`.
    pub fn bytes(file: &str) -> Vec<u8> {
        std::fs::read(Self::path(file)).expect("fixture file")
    }

    /// `name`'s certificate serial.
    pub fn serial(name: &str) -> Vec<u8> {
        sigillr_pki::cert::parse_client_cert(&Self::presented(name))
            .expect("parses")
            .serial
    }

    /// Serves OCSP `file` to requests for `name`'s serial.
    pub fn serve_ocsp(fetch: &FixtureFetch, name: &str, file: &str) {
        fetch.serve_ocsp_for(Self::OCSP_URL, &Self::serial(name), Self::bytes(file));
    }

    /// The fixture responders as the CA runs them: each leaf's own OCSP response, and `int.crl`.
    pub fn serve_all(fetch: &FixtureFetch) {
        Self::serve_ocsp(fetch, "ca_good", "ocsp_good_ca_good.der");
        Self::serve_ocsp(fetch, "ca_revoked", "ocsp_revoked_ca_revoked.der");
        Self::serve_ocsp(fetch, "ca_unknown", "ocsp_unknown_ca_unknown.der");
        fetch.serve(Self::CRL_URL, Self::bytes("int.crl"));
    }

    /// The fixture "public" root (FTR-012), which tests make public with
    /// `SIGILLR_PUBLIC_ROOTS_FILE`. It anchors `pub_int` (clientAuth, emailProtection) and
    /// `pub_server_int` (serverAuth), and through them every `pub_*` leaf.
    pub fn pub_root_path() -> PathBuf {
        Self::path("pub_root.cert.pem")
    }

    /// The OCSP responder every `pub_*` leaf names (AIA).
    pub const PUB_OCSP_URL: &'static str = "http://ocsp.public-test.invalid/";
    /// The CRL every `pub_*` leaf names (CDP); it lists `pub_revoked`.
    pub const PUB_CRL_URL: &'static str = "http://crl.public-test.invalid/pub_int.crl";

    /// The public fixtures' epoch: their OCSP responses' thisUpdate (nextUpdate 7 days later).
    /// They were made apart from FEAT-017's, so they carry their own.
    pub fn pub_epoch() -> OffsetDateTime {
        let text = std::fs::read_to_string(Self::path("pub_revocation.epoch")).expect("epoch");
        sigillr_model::format::parse_rfc3339(text.trim()).expect("epoch parses")
    }

    /// The fixture public CA's responders: OCSP for `pub_person`, `pub_client` (good) and
    /// `pub_revoked` (revoked), and `pub_int.crl`.
    pub fn serve_public(fetch: &FixtureFetch) {
        fetch.serve_ocsp_for(
            Self::PUB_OCSP_URL,
            &Self::serial("pub_person"),
            Self::bytes("ocsp_good_pub_person.der"),
        );
        fetch.serve_ocsp_for(
            Self::PUB_OCSP_URL,
            &Self::serial("pub_client"),
            Self::bytes("ocsp_good_pub_client.der"),
        );
        fetch.serve_ocsp_for(
            Self::PUB_OCSP_URL,
            &Self::serial("pub_revoked"),
            Self::bytes("ocsp_revoked_pub_revoked.der"),
        );
        fetch.serve(Self::PUB_CRL_URL, Self::bytes("pub_int.crl"));
    }

    /// `name`'s certificate as the login check accepts it at `now`, chained to the root, with no
    /// revocation check (for binding a key whose CA has not revoked it yet).
    pub fn checked(name: &str, now: OffsetDateTime) -> CheckedCert {
        let chain = Self::presented(name);
        let cert = sigillr_pki::cert::parse_client_cert(&chain).expect("parses");
        let trust = TrustAnchors::from_pem_file(&Self::root_path()).expect("root");
        let issuer = trust.verify(&chain, now).expect("chains to the root");
        CheckedCert {
            cert,
            issuer: Some(issuer),
        }
    }
}

//! sigillr-testkit: shared test helpers (a dev-dependency only).
//!
//! - [`TempRegistry`]: a fresh registry in a temporary directory, with its own service key;
//! - [`keys::random_spki`]: a random P-256 or Ed25519 SubjectPublicKeyInfo;
//! - [`fixtures::register_n`]: register `n` identities in one go;
//! - [`pg::TestDb`]: a fresh PostgreSQL database per test;
//! - [`tamper`]: substitute a registry object's file, as a volume writer would (DEF-007);
//! - [`webauthn::SoftAuthenticator`]: a software passkey authenticator (FTR-010);
//! - [`BenchRegistry`]: a registry filled once and packed, for the packing benchmarks (FTR-025);
//! - [`log_buffer`]: the one buffer a test program's captured log lines go to (MNT-005).

use std::path::{Path, PathBuf};

use sigillr_model::CommitId;
use sigillr_store::{Registry, RegistryConfig, StoreError};
use tempfile::TempDir;

/// The origin every temporary registry belongs to.
pub const TEST_ORIGIN: &str = "https://sigillr.test";
/// The committer host every temporary registry uses.
pub const TEST_HOST: &str = "sigillr.test";

mod bench_registry;
pub mod pg;
pub mod tamper;
pub mod tool;
pub mod webauthn;

pub use bench_registry::{BENCH_REGISTRY_FILE, BenchRegistry};

/// The one buffer, per process, that a test file's global log capture writes to (MNT-005).
///
/// Under `cargo test` the files of a crate's `tests/all.rs` share one process, and only one of
/// them can install the global `tracing` subscriber. Each file that captures logs writes to this
/// buffer, so whichever file's subscriber is installed, every file reads the same lines.
pub fn log_buffer() -> std::sync::Arc<std::sync::Mutex<Vec<u8>>> {
    static LOGS: std::sync::OnceLock<std::sync::Arc<std::sync::Mutex<Vec<u8>>>> =
        std::sync::OnceLock::new();
    LOGS.get_or_init(Default::default).clone()
}

/// 32 random bytes from the operating system.
pub(crate) fn random_32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("the OS gives random bytes");
    b
}

/// Writes a fresh unencrypted OpenSSH Ed25519 private key to `path`.
pub fn write_ed25519_key(path: &Path) -> ssh_key::PrivateKey {
    let kp = ssh_key::private::Ed25519Keypair::from_seed(&random_32());
    let key = ssh_key::PrivateKey::from(kp);
    let pem = key
        .to_openssh(ssh_key::LineEnding::LF)
        .expect("an Ed25519 key encodes");
    std::fs::write(path, pem.as_bytes()).expect("write the key file");
    key
}

/// A fresh, initialised and opened registry in a temporary directory. Dropping it removes the
/// directory.
pub struct TempRegistry {
    registry: Option<Registry>,
    config: RegistryConfig,
    root: CommitId,
    dir: TempDir,
}

impl TempRegistry {
    /// Creates the directory and a service key, runs `Registry::init`, then `Registry::open`.
    pub fn new() -> TempRegistry {
        let dir = tempfile::tempdir().expect("temp dir");
        let signing_key = dir.path().join("service_ed25519");
        write_ed25519_key(&signing_key);
        let config = RegistryConfig {
            path: dir.path().join("registry.git"),
            signing_key,
            extra_signers: None,
            origin: TEST_ORIGIN.to_owned(),
            committer_host: TEST_HOST.to_owned(),
            gc_every: 1000,
            pack: sigillr_store::PackPolicy::default(),
        };
        let root = Registry::init(&config).expect("Registry::init");
        let registry = Registry::open(&config).expect("Registry::open");
        TempRegistry {
            registry: Some(registry),
            config,
            root,
            dir,
        }
    }

    /// The open registry. Panics after [`TempRegistry::close`].
    pub fn registry(&self) -> &Registry {
        self.registry.as_ref().expect("the registry is open")
    }

    /// The open registry, mutably. Panics after [`TempRegistry::close`].
    pub fn registry_mut(&mut self) -> &mut Registry {
        self.registry.as_mut().expect("the registry is open")
    }

    /// Its configuration.
    pub fn config(&self) -> &RegistryConfig {
        &self.config
    }

    /// The bare repository directory.
    pub fn path(&self) -> &Path {
        &self.config.path
    }

    /// The service's private key file.
    pub fn signing_key_path(&self) -> &Path {
        &self.config.signing_key
    }

    /// The temporary directory holding the repository and the key.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// A path for a scratch file inside the temporary directory.
    pub fn scratch(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The root commit `init` made.
    pub fn root(&self) -> CommitId {
        self.root
    }

    /// Drops the open registry, releasing its lock.
    pub fn close(&mut self) {
        self.registry = None;
    }

    /// Opens the registry again (after [`TempRegistry::close`]).
    pub fn reopen(&mut self) -> Result<(), StoreError> {
        self.registry = None;
        self.registry = Some(Registry::open(&self.config)?);
        Ok(())
    }
}

impl Default for TempRegistry {
    fn default() -> Self {
        TempRegistry::new()
    }
}

/// Random public keys.
pub mod keys {
    use p256::elliptic_curve::sec1::ToSec1Point;
    use sigillr_model::{Fingerprint, Issuer, KeyType, KeyUsage, format};
    use sigillr_store::NewKey;
    use time::{Duration, OffsetDateTime};

    /// The key algorithms the kit generates.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Alg {
        /// ECDSA over NIST P-256.
        P256,
        /// Ed25519.
        Ed25519,
    }

    /// DER prefix of a P-256 SPKI, before the 65-byte uncompressed point.
    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];
    /// DER prefix of an Ed25519 SPKI, before the 32-byte public key.
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    /// A random SubjectPublicKeyInfo DER of a valid key.
    pub fn random_spki(alg: Alg) -> Vec<u8> {
        match alg {
            Alg::P256 => loop {
                // a random 32-byte scalar is out of range with negligible probability; retry
                if let Ok(sk) = p256::SecretKey::from_slice(&super::random_32()) {
                    let point = sk.public_key().to_sec1_point(false);
                    let mut der = P256_SPKI_PREFIX.to_vec();
                    der.extend_from_slice(point.as_bytes());
                    break der;
                }
            },
            Alg::Ed25519 => {
                let sk = ed25519_dalek::SigningKey::from_bytes(&super::random_32());
                let mut der = ED25519_SPKI_PREFIX.to_vec();
                der.extend_from_slice(sk.verifying_key().as_bytes());
                der
            }
        }
    }

    /// The algorithm name a key record carries.
    pub fn algorithm_name(alg: Alg) -> &'static str {
        match alg {
            Alg::P256 => "ecdsa-p256",
            Alg::Ed25519 => "ed25519",
        }
    }

    /// A new self-signed X.509 login key over a random SPKI, valid from `now` for a year.
    pub fn new_key(alg: Alg, now: OffsetDateTime) -> NewKey {
        new_key_from_spki(&random_spki(alg), alg, now)
    }

    /// A new self-signed X.509 login key over `spki`, valid from `now` for a year.
    pub fn new_key_from_spki(spki: &[u8], alg: Alg, now: OffsetDateTime) -> NewKey {
        NewKey {
            fingerprint: Fingerprint::of_spki(spki),
            public_key: format::spki_to_pem(spki),
            algorithm: algorithm_name(alg).to_owned(),
            key_type: KeyType::X509,
            usage: KeyUsage::Login,
            not_before: now,
            not_after: Some(now + Duration::days(365)),
            issuer: Issuer::SelfSigned,
            subkeys: Vec::new(),
        }
    }
}

/// Bulk registrations.
pub mod fixtures {
    use sigillr_model::{Kind, Pseudonym, UserId};
    use sigillr_store::{Register, Registry};
    use time::OffsetDateTime;

    use crate::keys::{Alg, new_key};

    /// The user_id fixture `i` gets: `user000001`, `user000002`, …
    pub fn user_id(i: usize) -> UserId {
        UserId::from_registry(&format!("user{i:06}")).expect("a valid user_id")
    }

    /// The `Register` request fixture `i` sends: a person with a fresh P-256 login key.
    pub fn register_request(i: usize, now: OffsetDateTime) -> Register {
        Register {
            user_id: user_id(i),
            kind: Kind::Person,
            pseudonym: Some(Pseudonym::from_registry(&format!("User {i}")).expect("pseudonym")),
            tags: Vec::new(),
            key: new_key(Alg::P256, now),
            notice_version: None,
            binding_until: None,
        }
    }

    /// Registers `n` identities, `user000001` to `user<n>`, one commit each, and returns their
    /// user_ids in order.
    pub fn register_n(reg: &Registry, n: usize, now: OffsetDateTime) -> Vec<UserId> {
        (1..=n)
            .map(|i| {
                let req = register_request(i, now);
                let id = req.user_id.clone();
                reg.register(req, now).expect("register");
                id
            })
            .collect()
    }
}

/// The path of one of the crate's own binaries, for a test to start it (DEF-032).
///
/// nextest sets `NEXTEST_BIN_EXE_<name>` when it runs a test, from an archive too, where the
/// compile-time path `built` (pass `env!("CARGO_BIN_EXE_<name>")`) may not exist: CI's integration
/// job runs the archive the test job built. Without the variable (plain `cargo test`), `built`.
pub fn bin_exe(name: &str, built: &str) -> PathBuf {
    match std::env::var_os(format!("NEXTEST_BIN_EXE_{name}")) {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(built),
    }
}

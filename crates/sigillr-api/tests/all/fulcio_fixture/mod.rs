//! The Sigstore fixtures of `scripts/gen-sigstore-fixture.sh` (certificates only), and the
//! certificate captured from the local Sigstore stack under `real/`.

#![allow(dead_code, reason = "each test uses some of the loaders")]

use std::path::PathBuf;
use std::sync::Arc;

use sigillr_api::sigstore::{SigstoreCfg, TrustRoots};

/// The fixtures' directory.
pub fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sigillr/tests/all/fixtures/sigstore")
}

/// The PEM text of `<name>.pem`.
pub fn pem(name: &str) -> String {
    std::fs::read_to_string(dir().join(format!("{name}.pem"))).expect("a fixture certificate")
}

/// The trust roots of the bundle `<name>.pem`.
pub fn roots(name: &str) -> TrustRoots {
    TrustRoots::load(&dir().join(format!("{name}.pem"))).expect("a fixture bundle")
}

/// The resolver's configuration over the bundle `<name>.pem`, with the default limits.
pub fn cfg(name: &str) -> Arc<SigstoreCfg> {
    Arc::new(SigstoreCfg {
        roots: roots(name),
        max_cert_bytes: 16384,
        max_chain_depth: 4,
    })
}

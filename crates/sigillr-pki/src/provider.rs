//! Installs the rustls crypto provider, once, at start.

use std::sync::{Arc, Once};

use rustls::crypto::CryptoProvider;

use crate::crypto;

static INSTALL: Once = Once::new();

/// Installs sigillr's provider as the process-wide rustls default. Safe to call more than once;
/// if another provider was installed first, that one stays (and [`provider`] still returns ours).
pub fn install_default_provider() {
    INSTALL.call_once(|| {
        let _ = crypto::rustls_provider().install_default();
    });
}

/// The provider to build rustls configurations with. Every configuration names it explicitly,
/// so none depends on which provider is the process default.
pub fn provider() -> Arc<CryptoProvider> {
    install_default_provider();
    Arc::new(crypto::rustls_provider())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_twice_is_harmless() {
        install_default_provider();
        install_default_provider();
        assert!(CryptoProvider::get_default().is_some());
        assert!(!provider().cipher_suites.is_empty());
    }
}

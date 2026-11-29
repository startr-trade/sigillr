//! The built-in public roots (FTR-012): Mozilla's web and email roots, generated from CCADB's
//! report by `scripts/public-roots.sh` (`make public-roots`, by hand at release time) and
//! committed under `public-roots/`. The data is CCADB's, under CDLA-Permissive-2.0; its licence
//! text ships beside it.

/// The committed bundle of Mozilla's web and email roots (CCADB, CDLA-Permissive-2.0).
pub const PUBLIC_ROOTS_PEM: &[u8] = include_bytes!("../public-roots/public-roots.pem");

/// Its provenance (`public-roots/SOURCE`): printed by nothing, kept for `sigillr --version`-style
/// tooling later.
pub const PUBLIC_ROOTS_SOURCE: &str = include_str!("../public-roots/SOURCE");

//! did:web documents (FEAT-042): each identity's valid keys as JsonWebKey2020 verification
//! methods at `/u/{user_id}/did.json`.

pub mod jwk;
pub mod material;

pub use jwk::{Jwk, to_jwk};
pub use material::{EcCurve, MaterialError, PublicMaterial, material};

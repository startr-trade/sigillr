//! sigillr-account: the identity rules behind the screens.
//!
//! The login check ([`login`]) now; registration, key tickets, the second factor, recovery and
//! the permanence notice join it in later items.

pub mod login;

pub use login::{
    CheckedCert, KeyStatus, LoggedIn, LoginCheck, LoginNotice, NoCaChecks, Refusal, RevocationCheck,
};

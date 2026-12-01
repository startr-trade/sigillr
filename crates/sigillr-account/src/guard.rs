//! The one rule for whether an identity may still be used (FEAT-036): logging in, refreshing a
//! token and binding a key all ask it.

use sigillr_model::IdentityStatus;

/// True for `Active` and `Disabling` (the identity keeps working during a disable's window);
/// false for every other status.
pub fn identity_usable(status: IdentityStatus) -> bool {
    matches!(status, IdentityStatus::Active | IdentityStatus::Disabling)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_active_and_disabling_are_usable() {
        assert!(identity_usable(IdentityStatus::Active));
        assert!(identity_usable(IdentityStatus::Disabling));
        assert!(!identity_usable(IdentityStatus::Disabled));
        assert!(!identity_usable(IdentityStatus::Retired));
    }
}

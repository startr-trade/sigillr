//! Organisations and their members (FEAT-046).
//!
//! An organisation is an identity of kind `organisation`; its `identity.yaml` lists its
//! `members` and, among them, its `admins`. Invitations wait in the private store and only
//! an accepted membership is published. Registering an organisation needs an invite code
//! issued by an active identity.

/// The window of [`OrgConfig::codes_per_window`] and how long a code's row is kept.
pub const CODE_WINDOW: time::Duration = time::Duration::days(30);

/// The organisation settings (`SIGILLR_ORG_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgConfig {
    /// How long an invitation may be accepted (`SIGILLR_ORG_INVITE_TTL_DAYS`, 14 days).
    pub invite_ttl: time::Duration,
    /// The most members an organisation lists (`SIGILLR_ORG_MAX_MEMBERS`, 1000).
    pub max_members: usize,
    /// How long an invite code is valid (`SIGILLR_ORG_CODE_TTL_DAYS`, 14 days).
    pub code_ttl: time::Duration,
    /// Codes one identity may issue in any [`CODE_WINDOW`] (`SIGILLR_ORG_CODES_PER_IDENTITY`, 5).
    pub codes_per_window: u32,
}

impl Default for OrgConfig {
    fn default() -> Self {
        OrgConfig {
            invite_ttl: time::Duration::days(14),
            max_members: 1000,
            code_ttl: time::Duration::days(14),
            codes_per_window: 5,
        }
    }
}

//! Delegation: work signed by a delegate (an agent, or an organisation's member) on behalf of a
//! registered identity or organisation, under a signed and expiring statement (FTR-028).

use std::time::Duration;

/// The SSH signature namespace a delegation statement is signed in.
pub const NAMESPACE: &str = "sigillr-delegation";

/// The default cap on a statement's window (`not_after - not_before`): 24 hours.
pub const DEFAULT_MAX_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

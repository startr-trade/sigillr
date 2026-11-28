//! Back-channel logout delivery (OpenID Connect Back-Channel Logout 1.0, ADR-0003): the
//! settings ([`LogoutConfig`]).

use std::time::Duration;

/// The default retry waits, in seconds (`SIGILLR_LOGOUT_BACKOFF_SECS`): after the first try
/// fails, one retry after each wait, so a delivery is retried five times over about two and a
/// half hours and given up after the sixth failure (Q-45 (a)). Placeholders, webhook practice.
pub const DEFAULT_BACKOFF_SECS: [u64; 5] = [10, 60, 300, 1800, 7200];

/// The logout settings (`SIGILLR_LOGOUT_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutConfig {
    /// One delivery's connect and request timeout (`SIGILLR_LOGOUT_TIMEOUT_SECS`, 5 s).
    pub timeout: Duration,
    /// The logout token's lifetime (`SIGILLR_LOGOUT_TOKEN_TTL_SECS`, 120 s).
    pub token_ttl: Duration,
    /// The wait before each retry (`SIGILLR_LOGOUT_BACKOFF_SECS`, [`DEFAULT_BACKOFF_SECS`]).
    pub backoff: Vec<Duration>,
    /// Deliveries in flight at once (`SIGILLR_LOGOUT_MAX_IN_FLIGHT`, 8).
    pub max_in_flight: usize,
    /// Whether receivers may be internal addresses and loopback `http`
    /// (`SIGILLR_LOGOUT_ALLOW_PRIVATE_TARGETS`, false; tests and kind only).
    pub allow_private_targets: bool,
    /// How often the dispatch job runs: fixed at 1 s, not a setting.
    pub poll_every: Duration,
}

impl Default for LogoutConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            token_ttl: Duration::from_secs(120),
            backoff: DEFAULT_BACKOFF_SECS
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
            max_in_flight: 8,
            allow_private_targets: false,
            poll_every: Duration::from_secs(1),
        }
    }
}

impl LogoutConfig {
    /// Attempts made before a delivery is given up: the first try and one retry per
    /// [`LogoutConfig::backoff`] entry.
    pub fn max_attempts(&self) -> usize {
        self.backoff.len() + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// R-1 support: the documented defaults, and the retry schedule: five retries after
    /// 10, 60, 300, 1800 and 7200 s, six attempts in all, given up about 2.6 h after the first.
    #[test]
    fn logout_config_defaults() {
        let c = LogoutConfig::default();
        assert_eq!(c.timeout, Duration::from_secs(5));
        assert_eq!(c.token_ttl, Duration::from_secs(120));
        assert_eq!(c.max_in_flight, 8);
        assert!(!c.allow_private_targets);
        assert_eq!(c.poll_every, Duration::from_secs(1));
        assert_eq!(DEFAULT_BACKOFF_SECS, [10, 60, 300, 1800, 7200]);
        assert_eq!(
            c.backoff,
            DEFAULT_BACKOFF_SECS.map(Duration::from_secs).to_vec()
        );
        assert_eq!(c.max_attempts(), 6);
        let span: u64 = DEFAULT_BACKOFF_SECS.iter().sum();
        assert_eq!(span, 9370, "about two and a half hours");
    }
}

//! Back-channel logout delivery (OpenID Connect Back-Channel Logout 1.0, ADR-0003): the
//! settings ([`LogoutConfig`]), the [`LogoutDispatcher`] that drains the private store's logout
//! outbox, and its job `logout-dispatch` ([`dispatch_job`]).
//!
//! Each due row is delivered as `POST <backchannel_logout_uri>` with
//! `logout_token=<a fresh logout token>`: `200` or `204` is delivered; `400`, `408`, `429`, `5xx`,
//! a timeout, a connection error or a signer failure is retried after the next
//! [`LogoutConfig::backoff`] wait; any other answer is a final failure. After the last retry
//! fails the row is given up and `logout.failed` is audited. A client with no URI (or gone) has
//! its row dropped. At most [`LogoutConfig::max_in_flight`] deliveries run at once, each under
//! its own timeout. One structured log line per attempt names the client and the status, never
//! the token.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use sigillr_account::{Job, JobError};
use sigillr_model::{Actor, AuditEvent, AuditSink, Clock, Subject, UserId};
use sigillr_private::{DueLogout, PrivateError, PrivateStore};
use sigillr_telemetry::{LogoutResult, Metrics};
use time::OffsetDateTime;
use url::Url;

use crate::clients::{ClientId, ClientRegistry};
use crate::keys::SigningKeys;
use crate::{logout_token, ssrf};

/// The job's name (`sigillr jobs run logout-dispatch`); its lock is `job:logout-dispatch`.
pub const DISPATCH_JOB: &str = "logout-dispatch";

/// The audit kind of a delivered logout.
pub const LOGOUT_SENT: &str = "logout.sent";

/// The audit kind of a logout given up.
pub const LOGOUT_FAILED: &str = "logout.failed";

/// How long a claimed row is held before another worker may take it (a crashed worker's rows
/// come back after it).
pub const CLAIM_LEASE: time::Duration = time::Duration::seconds(60);

/// How long delivered and given-up rows are kept (a placeholder; the audit sink holds the long
/// record).
pub const KEEP_ENDED: time::Duration = time::Duration::days(30);

/// How often the dispatch job purges ended rows.
pub const PURGE_EVERY: time::Duration = time::Duration::hours(1);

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

/// How one delivery attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryOutcome {
    /// The receiver answered `200` or `204`.
    Delivered(u16),
    /// Worth another attempt: `400`, `408`, `429`, `5xx` (the status), or a timeout, connection
    /// error or signer failure (`None`).
    Retry(Option<u16>),
    /// The receiver refused it for good (any other answer), or its URI no longer passes the
    /// destination rule (`None`).
    Failed(Option<u16>),
    /// The client has no back-channel logout URI, or is gone: nothing is sent.
    NoUri,
}

/// What an answer's status means.
fn classify(status: u16) -> DeliveryOutcome {
    match status {
        200 | 204 => DeliveryOutcome::Delivered(status),
        400 | 408 | 429 | 500..=599 => DeliveryOutcome::Retry(Some(status)),
        _ => DeliveryOutcome::Failed(Some(status)),
    }
}

/// Drains the logout outbox: claims due rows, delivers them, and records each outcome.
pub struct LogoutDispatcher {
    store: PrivateStore,
    clients: Arc<ClientRegistry>,
    keys: Arc<SigningKeys>,
    http: reqwest::Client,
    cfg: LogoutConfig,
    audit: Arc<dyn AuditSink>,
    clock: Arc<dyn Clock>,
    issuer: Url,
    metrics: Metrics,
    last_purge: Mutex<Option<OffsetDateTime>>,
}

impl std::fmt::Debug for LogoutDispatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LogoutDispatcher")
            .field("issuer", &self.issuer.as_str())
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

impl LogoutDispatcher {
    /// A dispatcher over `store`'s outbox, signing with `keys` as `issuer`, delivering with
    /// [`ssrf::http_client`] under `cfg`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: PrivateStore,
        clients: Arc<ClientRegistry>,
        keys: Arc<SigningKeys>,
        cfg: LogoutConfig,
        audit: Arc<dyn AuditSink>,
        clock: Arc<dyn Clock>,
        issuer: Url,
        metrics: Metrics,
    ) -> Self {
        Self {
            store,
            clients,
            keys,
            http: ssrf::http_client(&cfg),
            cfg,
            audit,
            clock,
            issuer,
            metrics,
            last_purge: Mutex::new(None),
        }
    }

    /// One run: purges ended rows if the last purge is an hour old, then claims due rows in
    /// batches of `max_in_flight`, delivers each batch at once, and records every outcome, until
    /// none is due. Returns how many rows it handled.
    pub async fn drain(&self) -> Result<usize, PrivateError> {
        self.purge_if_due().await?;
        let batch = i64::try_from(self.cfg.max_in_flight.max(1)).unwrap_or(i64::MAX);
        let mut handled = 0;
        loop {
            let due = self
                .store
                .logout_outbox()
                .claim_due(self.clock.now(), batch, CLAIM_LEASE)
                .await?;
            if due.is_empty() {
                return Ok(handled);
            }
            let outcomes = futures::future::join_all(due.iter().map(|d| self.deliver_one(d))).await;
            for (d, outcome) in due.iter().zip(outcomes) {
                self.settle(d, outcome).await?;
            }
            handled += due.len();
        }
    }

    /// One delivery attempt of `due`, without recording it.
    pub async fn deliver_one(&self, due: &DueLogout) -> DeliveryOutcome {
        let client_id = due.client_id.as_str();
        let client = match self.clients.get(&ClientId(due.client_id.clone())).await {
            Ok(Some(c)) => c,
            Ok(None) => return DeliveryOutcome::NoUri,
            Err(e) => {
                tracing::warn!(client_id, error = %e, "logout delivery: client lookup failed");
                return DeliveryOutcome::Retry(None);
            }
        };
        let Some(uri) = client.backchannel_logout_uri.clone() else {
            return DeliveryOutcome::NoUri;
        };
        if let Err(e) = ssrf::check_uri(&uri, self.cfg.allow_private_targets) {
            tracing::warn!(client_id, error = %e, "logout delivery: the URI is refused");
            return DeliveryOutcome::Failed(None);
        }
        let token = match logout_token::build(
            &self.keys,
            &self.issuer,
            &client,
            &due.user_id,
            self.clock.now(),
            self.cfg.token_ttl,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(client_id, error = %e, "logout delivery: the token could not be signed");
                return DeliveryOutcome::Retry(None);
            }
        };
        let sent = self
            .http
            .post(uri)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .header(reqwest::header::CACHE_CONTROL, "no-store")
            .body(format!("logout_token={token}"))
            .send()
            .await;
        match sent {
            Ok(resp) => classify(resp.status().as_u16()),
            Err(e) => {
                let why = if e.is_timeout() {
                    "timeout"
                } else {
                    "connection"
                };
                tracing::info!(client_id, error = why, "logout delivery: no answer");
                DeliveryOutcome::Retry(None)
            }
        }
    }

    /// Records `outcome` for `due`: marks the row, audits, counts and logs it.
    async fn settle(&self, due: &DueLogout, outcome: DeliveryOutcome) -> Result<(), PrivateError> {
        let out = self.store.logout_outbox();
        let now = self.clock.now();
        let attempt = usize::try_from(due.attempts).unwrap_or(0) + 1;
        let client_id = due.client_id.as_str();
        let (result, status) = match outcome {
            DeliveryOutcome::Delivered(s) => {
                out.mark_delivered(due.id, s, now).await?;
                self.audit_event(LOGOUT_SENT, &due.user_id, client_id, now);
                (LogoutResult::Delivered, Some(s))
            }
            DeliveryOutcome::Retry(s) if attempt < self.cfg.max_attempts() => {
                let wait = self.cfg.backoff[attempt - 1];
                let next = now + time::Duration::try_from(wait).unwrap_or(time::Duration::MAX);
                out.mark_retry(due.id, s, next).await?;
                (LogoutResult::Retry, s)
            }
            DeliveryOutcome::Retry(s) | DeliveryOutcome::Failed(s) => {
                out.mark_failed(due.id, s, now).await?;
                self.audit_event(LOGOUT_FAILED, &due.user_id, client_id, now);
                (LogoutResult::Failed, s)
            }
            DeliveryOutcome::NoUri => {
                out.drop_row(due.id).await?;
                (LogoutResult::NoUri, None)
            }
        };
        self.metrics.logout_delivery(result);
        tracing::info!(
            client_id,
            attempt,
            status,
            result = result.as_str(),
            "logout delivery"
        );
        Ok(())
    }

    fn audit_event(&self, kind: &'static str, user: &UserId, client_id: &str, at: OffsetDateTime) {
        self.audit.emit(AuditEvent {
            kind,
            at,
            actor: Actor::Service,
            subjects: vec![
                Subject::User(user.clone()),
                Subject::Client(client_id.to_owned()),
            ],
            correlation_id: None,
        });
    }

    async fn purge_if_due(&self) -> Result<(), PrivateError> {
        let now = self.clock.now();
        {
            let last = self.last_purge.lock().unwrap_or_else(|p| p.into_inner());
            if last.is_some_and(|t| now - t < PURGE_EVERY) {
                return Ok(());
            }
        }
        let n = self.store.logout_outbox().purge(now - KEEP_ENDED).await?;
        *self.last_purge.lock().unwrap_or_else(|p| p.into_inner()) = Some(now);
        if n > 0 {
            tracing::info!(rows = n, "logout outbox purged");
        }
        Ok(())
    }
}

/// The job `logout-dispatch`: [`LogoutDispatcher::drain`] every `poll_every` (1 s) on one replica,
/// under the scheduler's lock `job:logout-dispatch`.
pub fn dispatch_job(d: Arc<LogoutDispatcher>) -> Job {
    Job {
        name: DISPATCH_JOB,
        every: d.cfg.poll_every,
        run: Arc::new(move || {
            let d = Arc::clone(&d);
            Box::pin(async move {
                d.drain()
                    .await
                    .map(|_| ())
                    .map_err(|e| JobError::Failed(e.to_string()))
            })
        }),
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

    /// Which answers are delivered, retried or final.
    #[test]
    fn logout_status_classes() {
        for s in [200, 204] {
            assert_eq!(classify(s), DeliveryOutcome::Delivered(s));
        }
        for s in [400, 408, 429, 500, 502, 503, 599] {
            assert_eq!(classify(s), DeliveryOutcome::Retry(Some(s)), "{s}");
        }
        for s in [201, 202, 301, 302, 307, 401, 403, 404, 410] {
            assert_eq!(classify(s), DeliveryOutcome::Failed(Some(s)), "{s}");
        }
    }
}

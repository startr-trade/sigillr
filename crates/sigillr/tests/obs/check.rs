//! The observability check itself (FTR-007 T6): every panel's query and every alert rule's
//! expression, checked against what a Grafana's Prometheus (and Loki and Tempo) hold. The same
//! algorithm runs in local mode (the otel-lgtm stack, dashboards uploaded first) and remote mode
//! (a given Grafana, read only).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use url::form_urlencoded::byte_serialize;

pub use super::finding::{Finding, Level, Subject};

use super::dashboards::{DsKind, PanelQuery, dashboard_queries};
use super::grafana::{DsQuery, Grafana, GrafanaError, GrafanaTarget, RefResult};
use super::known_gaps::{Gap, GapKind};
use super::lgtm::Lgtm;
use super::not_driven;
use super::promql::{PromRefs, promql_refs};
use super::rules::AlertRule;
use super::scenario::{Driven, Gauge};
use super::selectors::{logql_selectors, traceql_attributes};

const DATA_WAIT: Duration = Duration::from_secs(60);
const DATA_POLL: Duration = Duration::from_secs(2);
const SETTLE: Duration = Duration::from_secs(30);
const SETTLE_POLL: Duration = Duration::from_secs(3);

/// Labels a query may read that no series carries as such.
const IMPLICIT_LABELS: &[&str] = &["__name__", "le", "quantile"];

/// The outcome of one check.
#[derive(Debug)]
pub struct Report {
    pub findings: Vec<Finding>,
    /// `local` or `remote`.
    pub mode: &'static str,
    pub elapsed: Duration,
}

impl Report {
    pub fn failures(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| f.level == Level::Fail)
    }

    /// No `Fail`.
    pub fn passed(&self) -> bool {
        self.failures().next().is_none()
    }

    /// Passed and no `Gap` (every `Gap` comes from a `kind: missing` entry; decision Q-2).
    pub fn gate_ok(&self) -> bool {
        self.passed() && !self.findings.iter().any(|f| f.level == Level::Gap)
    }

    fn count(&self, level: Level) -> usize {
        self.findings.iter().filter(|f| f.level == level).count()
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for x in &self.findings {
            writeln!(f, "{x}")?;
        }
        writeln!(
            f,
            "obs-check: {} ({} fail, {} gap, {} note) in {}s",
            if self.passed() { "pass" } else { "fail" },
            self.count(Level::Fail),
            self.count(Level::Gap),
            self.count(Level::Note),
            self.elapsed.as_secs()
        )?;
        let missing: BTreeSet<&str> = self
            .findings
            .iter()
            .filter(|x| x.level == Level::Gap)
            .filter_map(|x| x.metric.as_deref())
            .collect();
        if self.gate_ok() {
            write!(f, "gate dashboards-provisioned: ok")
        } else if missing.is_empty() {
            write!(f, "gate dashboards-provisioned: refused (the check failed)")
        } else {
            let list: Vec<&str> = missing.into_iter().collect();
            write!(
                f,
                "gate dashboards-provisioned: refused (missing: {})",
                list.join(", ")
            )
        }
    }
}

/// What to check.
#[derive(Debug, Clone)]
pub struct CheckInput {
    pub dashboards: Vec<Value>,
    pub rules: Vec<AlertRule>,
    pub gaps: Vec<Gap>,
    pub window: Duration,
    /// Local mode: the metrics the scenario moved off 0, waited for before checking.
    pub driven: Option<Driven>,
}

/// `5m`, `1h`, `90s`.
pub fn window_text(w: Duration) -> String {
    let s = w.as_secs();
    if s > 0 && s.is_multiple_of(3600) {
        format!("{}h", s / 3600)
    } else if s > 0 && s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

fn closed_by<'a>(gaps: &'a [Gap], metric: &str) -> Option<&'a str> {
    gaps.iter()
        .find(|g| g.metric == metric)
        .map(|g| g.closed_by.as_str())
}

/// The finding for a referenced metric with no series: a `Gap` when `known-gaps.yaml` lists it
/// as `missing`, else a `Fail`.
pub fn no_series(subject: Subject, metric: &str, gaps: &[Gap]) -> Finding {
    let gap = gaps
        .iter()
        .find(|g| g.metric == metric && g.kind == GapKind::Missing);
    match gap {
        Some(g) => Finding {
            level: Level::Gap,
            subject,
            metric: Some(metric.to_owned()),
            what: format!(
                "metric {metric} has no series (known gap, closed by {})",
                g.closed_by
            ),
        },
        None => Finding::fail(
            subject,
            Some(metric),
            format!("metric {metric} has no series"),
        ),
    }
}

/// The finding for a label the query reads that the metric's series do not carry.
pub fn no_label(subject: Subject, metric: &str, label: &str) -> Finding {
    Finding::fail(
        subject,
        Some(metric),
        format!("metric {metric} has no label {label}"),
    )
}

/// The note for a metric that stayed 0 over the window.
pub fn unexercised(subject: Subject, metric: &str, gaps: &[Gap]) -> Finding {
    let what = match closed_by(gaps, metric) {
        Some(item) => format!(
            "metric {metric} stayed 0 (not driven by the scenario; known gap, closed by {item})"
        ),
        None => format!("metric {metric} stayed 0 (not driven by the scenario)"),
    };
    Finding {
        level: Level::Note,
        subject,
        metric: Some(metric.to_owned()),
        what,
    }
}

/// What one instant query gave.
#[derive(Debug, Clone, PartialEq)]
pub enum Reading {
    /// The largest number in the answer.
    Value(f64),
    /// The query ran and returned no number.
    NoSample,
    /// Grafana or Prometheus answered with an error, or the call failed (text, no secret).
    Failed(String),
}

/// The finding for a metric's reading over the window, if it has one.
pub fn reading_finding(
    subject: Subject,
    metric: &str,
    reading: &Reading,
    gaps: &[Gap],
) -> Option<Finding> {
    match reading {
        Reading::Value(v) if *v == 0.0 => Some(unexercised(subject, metric, gaps)),
        Reading::Value(_) => None,
        Reading::NoSample => Some(Finding {
            level: Level::Note,
            subject,
            metric: Some(metric.to_owned()),
            what: format!(
                "metric {metric} has no sample over the window although its series exists (the check cannot tell whether the scenario moved it)"
            ),
        }),
        Reading::Failed(e) => Some(Finding::fail(
            subject,
            Some(metric),
            format!("the query for metric {metric} failed: {e}"),
        )),
    }
}

/// The finding for a gauge that should read `healthy` on a healthy instance, if it does not.
pub fn gauge_finding(metric: &str, healthy: f64, reading: &Reading) -> Option<Finding> {
    let what = match reading {
        Reading::Value(v) if (v - healthy).abs() <= f64::EPSILON => return None,
        Reading::Value(v) => {
            format!("metric {metric} read {v}, but {healthy} is its value on a healthy instance")
        }
        Reading::NoSample => {
            format!("metric {metric} has no sample, but a healthy instance exports {healthy}")
        }
        Reading::Failed(e) => format!("the query for metric {metric} failed: {e}"),
    };
    Some(Finding::fail(Subject::Scenario, Some(metric), what))
}

/// A report shown as a canary: headed and marked on every line, so a log reader cannot take
/// its failures for the job's result.
pub fn expected_failure_block(name: &str, why: &str, report: &Report) -> String {
    let mut out = format!(
        "=== {name}: EXPECTED TO FAIL ===\nThis run proves the check refuses {why}. The lines below are not the job's result.\n"
    );
    for line in report.to_string().lines() {
        out.push_str("  | ");
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&format!("=== end of the expected failure: {name} ==="));
    out
}

/// The run stops: Grafana refused the credentials, or the scenario's data never arrived.
struct Abort;

fn enc(s: &str) -> String {
    byte_serialize(s.as_bytes()).collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

struct Ctx<'a> {
    g: &'a Grafana,
    input: &'a CheckInput,
    findings: Vec<Finding>,
    prom: Option<String>,
    loki: Option<String>,
    tempo: Option<String>,
    emitted: BTreeSet<String>,
    series: BTreeMap<String, BTreeSet<String>>,
    readings: BTreeMap<String, Reading>,
}

impl Ctx<'_> {
    fn range(&self) -> (u64, u64) {
        let end = now_secs();
        (end.saturating_sub(self.input.window.as_secs()), end)
    }

    /// A Grafana error: `Unauthorized` stops the run, any other is a `Fail` and the run goes on.
    fn grafana_error(&mut self, subject: Subject, e: GrafanaError) -> Result<(), Abort> {
        let stop = matches!(e, GrafanaError::Unauthorized { .. });
        self.findings
            .push(Finding::fail(subject, None, e.to_string()));
        if stop { Err(Abort) } else { Ok(()) }
    }

    /// Step 1: the datasource of each kind.
    async fn datasources(&mut self, kinds: &BTreeSet<DsKind>) -> Result<bool, Abort> {
        let all = match self.g.datasources().await {
            Ok(d) => d,
            Err(e) => {
                self.grafana_error(Subject::Scenario, e)?;
                return Ok(false);
            }
        };
        let mut ok = true;
        for kind in kinds {
            let ty = kind.as_type();
            let over = std::env::var(format!("SIGILLR_OBS_DATASOURCE_{}", ty.to_uppercase()))
                .ok()
                .filter(|v| !v.trim().is_empty());
            let of: Vec<_> = all.iter().filter(|d| d.kind == ty).collect();
            let pick = match over {
                Some(uid) => Some(uid.trim().to_owned()),
                None => match of.iter().find(|d| d.is_default) {
                    Some(d) => Some(d.uid.clone()),
                    None if of.len() == 1 => Some(of[0].uid.clone()),
                    None => {
                        let what = if of.is_empty() {
                            format!("no {ty} datasource")
                        } else {
                            format!("ambiguous {ty} datasource")
                        };
                        self.findings
                            .push(Finding::fail(Subject::Scenario, None, what));
                        ok = false;
                        None
                    }
                },
            };
            match kind {
                DsKind::Prometheus => self.prom = pick,
                DsKind::Loki => self.loki = pick,
                DsKind::Tempo => self.tempo = pick,
            }
        }
        Ok(ok)
    }

    /// Step 2: the metric names Prometheus holds over the window, and the series labels of each
    /// referenced metric.
    async fn emitted(&mut self, metrics: &BTreeSet<String>) -> Result<(), Abort> {
        let Some(prom) = self.prom.clone() else {
            return Ok(());
        };
        let (start, end) = self.range();
        let path = format!("api/v1/label/__name__/values?start={start}&end={end}");
        self.emitted = match self.g.proxy_get(&prom, &path).await {
            Ok(v) => v["data"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|n| n.as_str().map(str::to_owned))
                .collect(),
            Err(e) => {
                self.grafana_error(Subject::Scenario, e)?;
                BTreeSet::new()
            }
        };
        self.series.clear();
        for m in metrics {
            if !self.emitted.contains(m) {
                continue;
            }
            let path = format!(
                "api/v1/series?match%5B%5D={}&start={start}&end={end}",
                enc(m)
            );
            let labels = match self.g.proxy_get(&prom, &path).await {
                Ok(v) => v["data"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_object)
                    .flat_map(|o| {
                        o.iter()
                            .filter(|(_, v)| v.as_str().is_some_and(|s| !s.is_empty()))
                            .map(|(k, _)| k.clone())
                    })
                    .collect(),
                Err(e) => {
                    self.grafana_error(Subject::Scenario, e)?;
                    BTreeSet::new()
                }
            };
            self.series.insert(m.clone(), labels);
        }
        Ok(())
    }

    /// A Prometheus query through `/api/ds/query`.
    async fn prom_query(&self, expr: &str, instant: bool) -> Result<RefResult, GrafanaError> {
        let prom = self.prom.clone().unwrap_or_default();
        let w = window_text(self.input.window);
        let q = DsQuery {
            queries: vec![json!({
                "refId": "A",
                "datasource": { "type": "prometheus", "uid": prom },
                "expr": expr,
                "range": !instant,
                "instant": instant,
                "intervalMs": 15000,
                "maxDataPoints": 100,
            })],
            from: format!("now-{w}"),
            to: "now".to_owned(),
        };
        let r = self.g.query(&q).await?;
        Ok(r.results.get("A").cloned().unwrap_or_default())
    }

    /// What an instant query gives. Only an `Unauthorized` ends the run.
    async fn instant_reading(&mut self, expr: &str) -> Result<Reading, Abort> {
        match self.prom_query(expr, true).await {
            Ok(r) => Ok(match r.error {
                Some(e) => Reading::Failed(e),
                None => r
                    .numbers()
                    .into_iter()
                    .reduce(f64::max)
                    .map_or(Reading::NoSample, Reading::Value),
            }),
            Err(e @ GrafanaError::Unauthorized { .. }) => {
                self.grafana_error(Subject::Scenario, e)?;
                Ok(Reading::NoSample)
            }
            Err(e) => Ok(Reading::Failed(e.to_string())),
        }
    }

    /// Step 3: waits until every driven metric is above 0 and every driven gauge reads its
    /// healthy value.
    async fn wait_for_data(&mut self, driven: &Driven) -> Result<(), Abort> {
        let started = Instant::now();
        let mut pending: Vec<&str> = driven.metrics.to_vec();
        let mut gauges: Vec<(&Gauge, Reading)> = driven
            .gauges
            .iter()
            .map(|g| (g, Reading::NoSample))
            .collect();
        loop {
            let mut still = Vec::new();
            for m in pending {
                let r = self.instant_reading(&format!("sum({m})")).await?;
                if !matches!(r, Reading::Value(v) if v > 0.0) {
                    still.push(m);
                }
            }
            pending = still;
            for (g, last) in &mut gauges {
                if gauge_finding(g.metric, g.healthy, last).is_some() {
                    *last = self.instant_reading(&format!("min({})", g.metric)).await?;
                }
            }
            let waiting = gauges
                .iter()
                .any(|(g, r)| gauge_finding(g.metric, g.healthy, r).is_some());
            if pending.is_empty() && !waiting {
                return Ok(());
            }
            if started.elapsed() >= DATA_WAIT {
                let mut stop = false;
                for m in pending {
                    self.findings.push(Finding::fail(
                        Subject::Scenario,
                        Some(m),
                        format!("the scenario drove `{m}` but it stayed 0 or absent"),
                    ));
                    stop = true;
                }
                for (g, r) in &gauges {
                    if let Some(f) = gauge_finding(g.metric, g.healthy, r) {
                        self.findings.push(f);
                        stop = true;
                    }
                }
                debug_assert!(stop);
                return Err(Abort);
            }
            tokio::time::sleep(DATA_POLL).await;
        }
    }

    /// The metric and label checks of one Prometheus expression; true when they all pass.
    async fn names(&mut self, subject: &Subject, refs: &PromRefs) -> Result<bool, Abort> {
        let mut ok = true;
        for m in &refs.metrics {
            if !self.emitted.contains(m) {
                self.findings
                    .push(no_series(subject.clone(), m, &self.input.gaps));
                ok = false;
            }
        }
        for re in &refs.name_regexes {
            let Some(prom) = self.prom.clone() else {
                continue;
            };
            let (start, end) = self.range();
            let sel = format!(
                "{{__name__=~\"{}\"}}",
                re.replace('\\', "\\\\").replace('"', "\\\"")
            );
            let path = format!(
                "api/v1/label/__name__/values?match%5B%5D={}&start={start}&end={end}",
                enc(&sel)
            );
            let found = match self.g.proxy_get(&prom, &path).await {
                Ok(v) => v["data"].as_array().is_some_and(|a| !a.is_empty()),
                Err(e) => {
                    self.grafana_error(subject.clone(), e)?;
                    true
                }
            };
            if !found {
                self.findings.push(Finding::fail(
                    subject.clone(),
                    Some(re),
                    format!("metric name regex `{re}` matches no metric"),
                ));
                ok = false;
            }
        }
        for (m, labels) in &refs.labels {
            let Some(have) = self.series.get(m) else {
                continue;
            };
            for l in labels {
                if IMPLICIT_LABELS.contains(&l.as_str()) || have.contains(l) {
                    continue;
                }
                self.findings.push(no_label(subject.clone(), m, l));
                ok = false;
            }
        }
        Ok(ok)
    }

    /// The data check of a Prometheus panel query: `None` when it passes, else the failure.
    async fn prom_data(&mut self, q: &PanelQuery) -> Result<Option<Finding>, Abort> {
        let w = window_text(self.input.window);
        let subject = q.subject();
        match self.prom_query(&q.text, false).await {
            Ok(r) => match r.error {
                Some(e) => Ok(Some(Finding::fail(
                    subject,
                    None,
                    format!("query error: {e}"),
                ))),
                None if r.has_number() => Ok(None),
                None => Ok(Some(Finding::fail(
                    subject,
                    None,
                    format!("query returned no data in the last {w}"),
                ))),
            },
            Err(e @ GrafanaError::Unauthorized { .. }) => {
                self.grafana_error(subject, e)?;
                Ok(None)
            }
            Err(e) => Ok(Some(Finding::fail(subject, None, e.to_string()))),
        }
    }

    /// The Loki checks of one panel query.
    async fn loki(&mut self, q: &PanelQuery) -> Result<(), Abort> {
        let subject = q.subject();
        let uid = q
            .ds_uid
            .clone()
            .or_else(|| self.loki.clone())
            .unwrap_or_default();
        let selectors = match logql_selectors(&q.text) {
            Ok(s) => s,
            Err(e) => {
                self.findings.push(Finding::fail(
                    subject,
                    None,
                    format!("the query cannot be read: {e}"),
                ));
                return Ok(());
            }
        };
        let (start, end) = self.range();
        for s in &selectors {
            let path = format!(
                "loki/api/v1/series?match%5B%5D={}&start={start}&end={end}",
                enc(s)
            );
            match self.g.proxy_get(&uid, &path).await {
                Ok(v) if v["data"].as_array().is_some_and(|a| !a.is_empty()) => {}
                Ok(_) => self.findings.push(Finding::fail(
                    subject.clone(),
                    Some(s),
                    format!("selector {s} has no streams"),
                )),
                Err(e) => self.grafana_error(subject.clone(), e)?,
            }
        }
        let w = window_text(self.input.window);
        let dq = DsQuery {
            queries: vec![json!({
                "refId": "A",
                "datasource": { "type": "loki", "uid": uid },
                "expr": q.text,
                "queryType": "range",
                "maxLines": 10,
            })],
            from: format!("now-{w}"),
            to: "now".to_owned(),
        };
        match self.g.query(&dq).await {
            Ok(r) => {
                let a = r.results.get("A").cloned().unwrap_or_default();
                if let Some(e) = a.error {
                    self.findings
                        .push(Finding::fail(subject, None, format!("query error: {e}")));
                } else if !a.has_rows() {
                    self.findings.push(Finding::fail(
                        subject,
                        None,
                        format!("query returned no data in the last {w}"),
                    ));
                }
            }
            Err(e) => self.grafana_error(subject, e)?,
        }
        Ok(())
    }

    /// The Tempo checks of one panel query.
    async fn tempo(&mut self, q: &PanelQuery) -> Result<(), Abort> {
        let subject = q.subject();
        let uid = q
            .ds_uid
            .clone()
            .or_else(|| self.tempo.clone())
            .unwrap_or_default();
        let attrs = match traceql_attributes(&q.text) {
            Ok(a) => a,
            Err(e) => {
                self.findings.push(Finding::fail(
                    subject,
                    None,
                    format!("the query cannot be read: {e}"),
                ));
                return Ok(());
            }
        };
        let tags = match self.g.proxy_get(&uid, "api/v2/search/tags?scope=all").await {
            Ok(v) => v,
            Err(e) => return self.grafana_error(subject, e),
        };
        let mut scoped: BTreeSet<(String, String)> = BTreeSet::new();
        for s in tags["scopes"].as_array().into_iter().flatten() {
            let scope = s["name"].as_str().unwrap_or("").to_owned();
            for t in s["tags"].as_array().into_iter().flatten() {
                if let Some(t) = t.as_str() {
                    scoped.insert((scope.clone(), t.to_owned()));
                }
            }
        }
        for a in &attrs {
            let (scope, name) = match a.strip_prefix('.') {
                Some(n) => (None, n),
                None => {
                    let (s, n) = a.split_once('.').unwrap_or(("", a));
                    (Some(s), n)
                }
            };
            let found = scoped
                .iter()
                .any(|(s, t)| t == name && scope.is_none_or(|want| s.as_str() == want));
            if !found {
                self.findings.push(Finding::fail(
                    subject.clone(),
                    Some(a),
                    format!("attribute {a} is not in Tempo's tags"),
                ));
            }
        }
        let (start, end) = self.range();
        let path = format!(
            "api/search?q={}&start={start}&end={end}&limit=1",
            enc(&q.text)
        );
        match self.g.proxy_get(&uid, &path).await {
            Ok(v) if v["traces"].as_array().is_some_and(|a| !a.is_empty()) => {}
            Ok(_) => {
                let w = window_text(self.input.window);
                self.findings.push(Finding::fail(
                    subject,
                    None,
                    format!("query returned no trace in the last {w}"),
                ));
            }
            Err(e) => self.grafana_error(subject, e)?,
        }
        Ok(())
    }

    /// What `metric` read over the window (cached): the largest sum in the window, and when
    /// that gives no sample, the plain sum once.
    async fn window_reading(&mut self, metric: &str) -> Result<Reading, Abort> {
        if let Some(r) = self.readings.get(metric) {
            return Ok(r.clone());
        }
        let w = window_text(self.input.window);
        let mut r = self
            .instant_reading(&format!("max_over_time(sum({metric})[{w}:15s])"))
            .await?;
        if r == Reading::NoSample {
            r = self.instant_reading(&format!("sum({metric})")).await?;
        }
        self.readings.insert(metric.to_owned(), r.clone());
        Ok(r)
    }

    /// The notes (and failed-query failures) for the metrics `refs` reads.
    async fn notes(&mut self, subject: &Subject, refs: &PromRefs) -> Result<(), Abort> {
        let (driven, gauges): (&[&str], Vec<&str>) =
            self.input.driven.as_ref().map_or((&[], Vec::new()), |d| {
                (d.metrics, d.gauges.iter().map(|g| g.metric).collect())
            });
        for m in &refs.metrics {
            if !self.emitted.contains(m)
                || driven.contains(&m.as_str())
                || gauges.contains(&m.as_str())
            {
                continue;
            }
            let reading = self.window_reading(m).await?;
            if let Some(f) = reading_finding(subject.clone(), m, &reading, &self.input.gaps) {
                self.findings.push(f);
            }
        }
        Ok(())
    }

    async fn run(&mut self) -> Result<(), Abort> {
        // The queries and their references.
        let mut queries = Vec::new();
        for d in &self.input.dashboards {
            match dashboard_queries(d) {
                Ok(q) => queries.extend(q),
                Err(f) => self.findings.extend(f),
            }
        }
        let mut prom_queries: Vec<(PanelQuery, PromRefs)> = Vec::new();
        let mut kinds = BTreeSet::new();
        for q in queries.iter() {
            if q.kind == DsKind::Prometheus {
                match promql_refs(&q.text) {
                    Ok(r) => prom_queries.push((q.clone(), r)),
                    Err(e) => self.findings.push(Finding::fail(
                        q.subject(),
                        None,
                        format!("the query cannot be read: {e}"),
                    )),
                }
            }
            if q.ds_uid.is_none() {
                kinds.insert(q.kind);
            }
        }
        let mut rules: Vec<(&AlertRule, PromRefs)> = Vec::new();
        for r in &self.input.rules {
            match promql_refs(&r.expr) {
                Ok(refs) => rules.push((r, refs)),
                Err(e) => self.findings.push(Finding::fail(
                    rule_subject(r),
                    None,
                    format!("the expression cannot be read: {e}"),
                )),
            }
        }
        if !rules.is_empty() || self.input.driven.is_some() || !prom_queries.is_empty() {
            kinds.insert(DsKind::Prometheus);
        }
        let metrics: BTreeSet<String> = prom_queries
            .iter()
            .map(|(_, r)| r)
            .chain(rules.iter().map(|(_, r)| r))
            .flat_map(|r| r.metrics.iter().cloned())
            .collect();

        // 1. Datasources.
        if !self.datasources(&kinds).await? {
            return Ok(());
        }
        // 2. and 3. The emitted set, after the scenario's data arrived.
        if let Some(driven) = self.input.driven {
            self.wait_for_data(&driven).await?;
        }
        self.emitted(&metrics).await?;

        // 4. Panels.
        let mut unsettled: Vec<PanelQuery> = Vec::new();
        for (q, refs) in &prom_queries {
            let subject = q.subject();
            if !self.names(&subject, refs).await? {
                continue;
            }
            if let Some(f) = self.prom_data(q).await? {
                unsettled.push(q.clone());
                if self.input.driven.is_none() {
                    self.findings.push(f);
                }
            }
            self.notes(&subject, refs).await?;
        }
        for q in &queries {
            match q.kind {
                DsKind::Prometheus => {}
                DsKind::Loki => self.loki(q).await?,
                DsKind::Tempo => self.tempo(q).await?,
            }
        }

        // 5. Settle loop (local mode only).
        if self.input.driven.is_some() && !unsettled.is_empty() {
            let started = Instant::now();
            let mut last: Vec<Finding> = Vec::new();
            loop {
                last.clear();
                let mut still = Vec::new();
                for q in unsettled {
                    if let Some(f) = self.prom_data(&q).await? {
                        last.push(f);
                        still.push(q);
                    }
                }
                unsettled = still;
                if unsettled.is_empty() || started.elapsed() >= SETTLE {
                    break;
                }
                tokio::time::sleep(SETTLE_POLL).await;
            }
            self.findings.extend(last);
        }

        // 6. Rules.
        for (r, refs) in &rules {
            let subject = rule_subject(r);
            match self.prom_query(&r.expr, true).await {
                Ok(res) => {
                    if let Some(e) = res.error {
                        self.findings.push(Finding::fail(
                            subject.clone(),
                            None,
                            format!("the expression does not parse: {e}"),
                        ));
                    }
                }
                Err(e) => self.grafana_error(subject.clone(), e)?,
            }
            if self.names(&subject, refs).await? {
                self.notes(&subject, refs).await?;
            }
        }

        // 7. Stale gaps.
        for g in &self.input.gaps {
            if g.kind == GapKind::Missing && self.emitted.contains(&g.metric) {
                self.findings.push(Finding::fail(
                    Subject::Scenario,
                    Some(&g.metric),
                    format!(
                        "known gap now closed: remove the entry for {} (closed by {})",
                        g.metric, g.closed_by
                    ),
                ));
            }
        }
        Ok(())
    }
}

fn rule_subject(r: &AlertRule) -> Subject {
    Subject::Rule {
        group: r.group.clone(),
        alert: r.alert.clone(),
    }
}

async fn run_check(g: &Grafana, input: &CheckInput, findings: Vec<Finding>) -> Vec<Finding> {
    let mut ctx = Ctx {
        g,
        input,
        findings,
        prom: None,
        loki: None,
        tempo: None,
        emitted: BTreeSet::new(),
        series: BTreeMap::new(),
        readings: BTreeMap::new(),
    };
    let completed = ctx.run().await.is_ok();
    let mut findings = ctx.findings;
    // Local mode: every panel and rule showed data or is in the guide's not-driven table.
    if completed && input.driven.is_some() {
        let more = not_driven::repo_table_findings(&input.dashboards, &input.rules, &findings);
        findings.extend(more);
    }
    findings
}

/// The shared algorithm: starts nothing and writes nothing.
pub async fn check(g: &Grafana, input: &CheckInput) -> Report {
    let started = Instant::now();
    let mode = if input.driven.is_some() {
        "local"
    } else {
        "remote"
    };
    let findings = run_check(g, input, Vec::new()).await;
    Report {
        findings,
        mode,
        elapsed: started.elapsed(),
    }
}

/// Local mode: uploads each dashboard (`overwrite: true`, `id: null`), reads it back by uid,
/// and checks the stored copy, which proves Grafana accepted it.
pub async fn check_local(lgtm: &Lgtm, mut input: CheckInput) -> Report {
    let started = Instant::now();
    let g = Grafana::new(lgtm.local_target()).expect("loopback client");
    let mut findings = Vec::new();
    let mut stored = Vec::new();
    for d in &input.dashboards {
        let uid = d["uid"].as_str().unwrap_or("").to_owned();
        if let Err(e) = g.put_dashboard(d).await {
            findings.push(Finding::fail(
                Subject::Scenario,
                None,
                format!("dashboard {uid} was not stored: {e}"),
            ));
            continue;
        }
        match g.dashboard(&uid).await {
            Ok(Some(copy)) => stored.push(copy),
            Ok(None) => findings.push(Finding::fail(
                Subject::Scenario,
                None,
                format!("dashboard {uid} cannot be read back"),
            )),
            Err(e) => findings.push(Finding::fail(
                Subject::Scenario,
                None,
                format!("dashboard {uid} cannot be read back: {e}"),
            )),
        }
    }
    input.dashboards = stored;
    let findings = run_check(&g, &input, findings).await;
    Report {
        findings,
        mode: "local",
        elapsed: started.elapsed(),
    }
}

/// `panels` with `id`, `version` and `gridPos` dropped at every depth.
fn comparable(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .filter(|(k, _)| !matches!(k.as_str(), "id" | "version" | "gridPos"))
                .map(|(k, v)| (k.clone(), comparable(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(comparable).collect()),
        other => other.clone(),
    }
}

/// Remote mode: finds each repository dashboard by uid on the given Grafana (never writes),
/// notes a copy whose panels differ (decision Q-5), and checks the found copy. The rules are the
/// repository's (decision Q-4).
pub async fn check_given(
    target: GrafanaTarget,
    mut input: CheckInput,
) -> Result<Report, GrafanaError> {
    let started = Instant::now();
    let g = Grafana::new(target)?;
    let mut findings = Vec::new();
    let mut found = Vec::new();
    for d in &input.dashboards {
        let uid = d["uid"].as_str().unwrap_or("").to_owned();
        match g.dashboard(&uid).await {
            Ok(Some(copy)) => {
                if comparable(&copy["panels"]) != comparable(&d["panels"]) {
                    findings.push(Finding {
                        level: Level::Note,
                        subject: Subject::Scenario,
                        metric: None,
                        what: format!(
                            "dashboard {uid} on the given Grafana differs from the repository's copy"
                        ),
                    });
                }
                found.push(copy);
            }
            Ok(None) => findings.push(Finding::fail(
                Subject::Scenario,
                None,
                format!("dashboard {uid} is not on the given Grafana"),
            )),
            Err(e @ GrafanaError::Unauthorized { .. }) => {
                return Ok(Report {
                    findings: vec![Finding::fail(Subject::Scenario, None, e.to_string())],
                    mode: "remote",
                    elapsed: started.elapsed(),
                });
            }
            Err(e) => findings.push(Finding::fail(Subject::Scenario, None, e.to_string())),
        }
    }
    input.dashboards = found;
    input.driven = None;
    let findings = run_check(&g, &input, findings).await;
    Ok(Report {
        findings,
        mode: "remote",
        elapsed: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_lines_name_subject_and_metric() {
        let gaps = vec![Gap {
            metric: "sigillr_ca_status_unknown_keys".into(),
            recorder: None,
            kind: GapKind::Missing,
            closed_by: "FEAT-017".into(),
        }];
        let panel = |uid: &str, id: u64, title: &str| Subject::Panel {
            dashboard_uid: uid.into(),
            panel_id: id,
            title: title.into(),
        };
        let rule = |g: &str, a: &str| Subject::Rule {
            group: g.into(),
            alert: a.into(),
        };
        let report = Report {
            findings: vec![
                no_series(
                    panel(
                        "sigillr-service-health",
                        6,
                        "Seconds since the last index rebuild",
                    ),
                    "sigillr_index_rebuild_last_success_timestamp_seconds",
                    &gaps,
                ),
                no_series(
                    rule("sigillr-second-factor", "KmsErrors"),
                    "sigillr_kms_errors_total",
                    &gaps,
                ),
                no_label(
                    panel("sigillr-release-view", 2, "Instances per release"),
                    "sigillr_lookups_total",
                    "service_version",
                ),
                Finding::fail(
                    panel(
                        "sigillr-service-health",
                        3,
                        "Lookups per minute by key and result",
                    ),
                    None,
                    format!(
                        "query returned no data in the last {}",
                        window_text(Duration::from_secs(300))
                    ),
                ),
                no_series(
                    rule("sigillr-revocation", "CaStatusUnknown"),
                    "sigillr_ca_status_unknown_keys",
                    &gaps,
                ),
                unexercised(
                    panel(
                        "sigillr-service-health",
                        2,
                        "Revocations per minute by who revoked",
                    ),
                    "sigillr_revocations_total",
                    &[],
                ),
            ],
            mode: "local",
            elapsed: Duration::from_millis(84_400),
        };
        let want = "\
FAIL panel sigillr-service-health#6 \"Seconds since the last index rebuild\": metric sigillr_index_rebuild_last_success_timestamp_seconds has no series
FAIL rule sigillr-second-factor/KmsErrors: metric sigillr_kms_errors_total has no series
FAIL panel sigillr-release-view#2 \"Instances per release\": metric sigillr_lookups_total has no label service_version
FAIL panel sigillr-service-health#3 \"Lookups per minute by key and result\": query returned no data in the last 5m
GAP  rule sigillr-revocation/CaStatusUnknown: metric sigillr_ca_status_unknown_keys has no series (known gap, closed by FEAT-017)
NOTE panel sigillr-service-health#2 \"Revocations per minute by who revoked\": metric sigillr_revocations_total stayed 0 (not driven by the scenario)
obs-check: fail (4 fail, 1 gap, 1 note) in 84s
gate dashboards-provisioned: refused (missing: sigillr_ca_status_unknown_keys)";
        assert_eq!(report.to_string(), want);
        assert!(!report.passed() && !report.gate_ok());
        let gap_only = Report {
            findings: report.findings[4..].to_vec(),
            mode: "local",
            elapsed: Duration::from_secs(3),
        };
        assert!(gap_only.passed() && !gap_only.gate_ok());
        let clean = Report {
            findings: report.findings[5..].to_vec(),
            mode: "local",
            elapsed: Duration::from_secs(3),
        };
        assert!(clean.to_string().ends_with(
            "obs-check: pass (0 fail, 0 gap, 1 note) in 3s\ngate dashboards-provisioned: ok"
        ));
    }

    fn gap(metric: &str) -> Gap {
        Gap {
            metric: metric.into(),
            recorder: None,
            kind: GapKind::Missing,
            closed_by: "FEAT-017".into(),
        }
    }

    #[test]
    fn reading_finding_says_which_of_three_cases() {
        let gaps = vec![gap("m_known")];
        let f = |m: &str, r: Reading| reading_finding(Subject::Scenario, m, &r, &gaps);
        let zero = f("m", Reading::Value(0.0)).expect("a note");
        assert_eq!(zero.level, Level::Note);
        assert!(zero.what.ends_with("stayed 0 (not driven by the scenario)"));
        let known = f("m_known", Reading::Value(0.0)).expect("a note");
        assert!(known.what.contains("known gap, closed by FEAT-017"));
        assert!(f("m", Reading::Value(2.0)).is_none());
        let none = f("m", Reading::NoSample).expect("a note");
        assert_eq!(none.level, Level::Note);
        assert!(none.what.contains("has no sample"));
        assert!(!none.what.contains("stayed 0"));
        let bad = f("m", Reading::Failed("boom".into())).expect("a failure");
        assert_eq!(bad.level, Level::Fail);
        assert!(bad.what.contains("failed") && bad.what.contains("boom"));
    }

    #[test]
    fn failed_query_is_a_failure_not_a_note() {
        let report = |r: Reading| Report {
            findings: reading_finding(Subject::Scenario, "m", &r, &[])
                .into_iter()
                .collect(),
            mode: "local",
            elapsed: Duration::from_secs(1),
        };
        assert!(!report(Reading::Failed("boom".into())).passed());
        assert!(report(Reading::NoSample).passed());
    }

    #[test]
    fn gauge_finding_checks_the_healthy_value() {
        assert!(gauge_finding("g", 1.0, &Reading::Value(1.0)).is_none());
        let off = gauge_finding("g", 1.0, &Reading::Value(0.0)).expect("a failure");
        assert_eq!(off.level, Level::Fail);
        assert!(off.what.contains("read 0") && off.what.contains("1 is its value"));
        assert_eq!(
            gauge_finding("g", 1.0, &Reading::NoSample).map(|f| f.level),
            Some(Level::Fail)
        );
        assert_eq!(
            gauge_finding("g", 1.0, &Reading::Failed("x".into())).map(|f| f.level),
            Some(Level::Fail)
        );
    }

    #[test]
    fn registry_verified_is_a_declared_healthy_gauge() {
        let g = super::super::scenario::DRIVEN
            .gauges
            .iter()
            .find(|g| g.metric == "sigillr_registry_verified")
            .expect("declared");
        assert_eq!(g.healthy, 1.0);
        assert!(
            !super::super::scenario::DRIVEN
                .metrics
                .contains(&"sigillr_registry_verified")
        );
    }

    #[test]
    fn expected_failure_block_heads_and_marks_every_line() {
        let report = Report {
            findings: vec![Finding::fail(Subject::Scenario, Some("m"), "bad")],
            mode: "local",
            elapsed: Duration::from_secs(3),
        };
        let block = expected_failure_block("n", "a thing", &report);
        let lines: Vec<&str> = block.lines().collect();
        assert_eq!(lines[0], "=== n: EXPECTED TO FAIL ===");
        assert_eq!(
            *lines.last().unwrap(),
            "=== end of the expected failure: n ==="
        );
        let middle = &lines[2..lines.len() - 1];
        assert!(middle.iter().all(|l| l.starts_with("  | ")));
        let got: Vec<&str> = middle.iter().map(|l| &l[4..]).collect();
        let want = report.to_string();
        assert_eq!(got, want.lines().collect::<Vec<_>>());
    }
}

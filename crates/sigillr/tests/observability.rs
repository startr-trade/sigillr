//! FTR-007: the observability check. The dashboards and alert rules in `deploy/` are proven
//! against a running instance: `make obs-check` runs the local mode (the pinned otel-lgtm stack
//! in docker, a Sigillr instance exporting to it, scripted traffic), `make obs-check-remote` the
//! operator's run against a given Grafana. Each test prints its report to stderr.

mod obs;
mod support;

use sigillr_testkit::tool::{TOOL_TIMEOUT, run_tool};
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use obs::grafana::{Auth, Grafana, GrafanaTarget, Secret};
use obs::{
    AlertRule, CheckInput, DRIVEN, Level, Lgtm, Report, Subject, check_given, check_local,
    load_known_gaps, load_repo_dashboards, load_rules, target_from_env,
};
use serde_json::{Value, json};
use sigillr_telemetry::{Telemetry, TelemetryConfig};
use support::{Options, TestServer};

/// The local window (fixed, Design "Configuration").
const LOCAL_WINDOW: Duration = Duration::from_secs(300);
/// Budgets (Design "Concurrency, timeouts and failure handling").
const LOCAL_BUDGET: Duration = Duration::from_secs(240);
const REMOTE_BUDGET: Duration = Duration::from_secs(90);

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn repo_dashboards() -> Vec<Value> {
    load_repo_dashboards(&root())
        .into_iter()
        .map(|(_, d)| d)
        .collect()
}

fn repo_rules() -> Vec<AlertRule> {
    load_rules(&root().join("deploy/alerts/sigillr.rules.yaml")).expect("rules file")
}

fn repo_gaps() -> Vec<obs::Gap> {
    load_known_gaps(&root().join("deploy/observability/known-gaps.yaml")).expect("known gaps")
}

/// The stack, an instance exporting to it every second, and the scenario's traffic. The
/// telemetry is held until the test ends.
struct Running {
    server: TestServer,
    _telemetry: Telemetry,
    lgtm: Lgtm,
}

async fn running() -> Running {
    let lgtm = Lgtm::start().await;
    let telemetry = Telemetry::start(TelemetryConfig {
        endpoint: Some(lgtm.otlp_grpc.clone()),
        export_interval: obs::scenario::EXPORT_INTERVAL,
        service_version: env!("CARGO_PKG_VERSION"),
    })
    .expect("telemetry starts");
    let server = TestServer::start_with(Options {
        metrics: Some(telemetry.metrics.clone()),
        ..Default::default()
    })
    .await;
    let driven = obs::scenario::run(&server).await;
    assert_eq!(driven.metrics, DRIVEN.metrics);
    Running {
        server,
        _telemetry: telemetry,
        lgtm,
    }
}

fn local_input(dashboards: Vec<Value>, rules: Vec<AlertRule>) -> CheckInput {
    CheckInput {
        dashboards,
        rules,
        gaps: repo_gaps(),
        window: LOCAL_WINDOW,
        driven: Some(DRIVEN),
    }
}

fn show(name: &str, report: &Report) {
    eprintln!("--- {name} ({}) ---\n{report}", report.mode);
}

fn show_expected_failure(name: &str, why: &str, report: &Report) {
    eprintln!("{}", obs::check::expected_failure_block(name, why, report));
}

fn our_containers() -> usize {
    let out = run_tool(
        Command::new("docker").args([
            "ps",
            "-q",
            "--filter",
            &format!("label={}", obs::lgtm::LABEL),
        ]),
        TOOL_TIMEOUT,
    )
    .expect("docker ps");
    String::from_utf8_lossy(&out.stdout).lines().count()
}

/// R-1. The stack and an instance exporting to it, with sign-ups and lookups: every panel of
/// both dashboards returns data, both read back by uid, within the budget.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: otel-lgtm"]
async fn dashboards_show_data_from_running_instance() {
    let run = running().await;
    let report = check_local(&run.lgtm, local_input(repo_dashboards(), Vec::new())).await;
    show("dashboards_show_data_from_running_instance", &report);
    assert!(report.passed(), "{report}");
    assert!(
        !report
            .to_string()
            .contains("sigillr_registry_verified stayed"),
        "{report}"
    );
    let g = Grafana::new(run.lgtm.local_target()).expect("client");
    for uid in ["sigillr-service-health", "sigillr-release-view"] {
        let d = g.dashboard(uid).await.expect("read back");
        assert!(d.is_some(), "dashboard {uid} is not stored");
    }
    assert!(
        report.elapsed <= LOCAL_BUDGET,
        "the local check took {}s (budget {}s)",
        report.elapsed.as_secs(),
        LOCAL_BUDGET.as_secs()
    );
    drop(run.server);
}

/// R-2. The repository's rules read only emitted metrics (or known gaps); a canary rule and a
/// canary dashboard that read what is not emitted fail, naming the rule or panel and the metric.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: otel-lgtm"]
async fn alert_rules_read_only_emitted_metrics() {
    let run = running().await;
    let report = check_local(&run.lgtm, local_input(Vec::new(), repo_rules())).await;
    show("alert_rules_read_only_emitted_metrics", &report);
    assert!(report.passed(), "{report}");
    assert!(
        !report
            .to_string()
            .contains("sigillr_registry_verified stayed"),
        "{report}"
    );

    let canary_rule = AlertRule {
        group: "obs-canary".into(),
        alert: "ObsCanary".into(),
        expr: "sigillr_not_a_metric_total > 0".into(),
    };
    let target = |expr: &str| json!([{ "refId": "A", "datasource": {"type": "prometheus", "uid": "${datasource}"}, "expr": expr }]);
    let canary_dashboard = json!({
        "uid": "obs-canary",
        "title": "Observability check canary",
        "schemaVersion": 39,
        "templating": {"list": [{"name": "datasource", "type": "datasource", "query": "prometheus"}]},
        "panels": [
            {"id": 1, "type": "timeseries", "title": "Not a metric", "targets": target("sum(rate(sigillr_not_a_metric_total[5m]))")},
            {"id": 2, "type": "timeseries", "title": "No such label", "targets": target("sum by (no_such_label) (sigillr_lookups_total)")},
        ],
    });
    let canary = check_local(
        &run.lgtm,
        local_input(vec![canary_dashboard], vec![canary_rule]),
    )
    .await;
    show_expected_failure(
        "alert_rules_read_only_emitted_metrics (canary)",
        "a rule and a dashboard that read metrics that do not exist",
        &canary,
    );
    let fails: Vec<String> = canary.failures().map(ToString::to_string).collect();
    assert_eq!(fails.len(), 3, "{canary}");
    let named = |subject: &str, metric: &str, label: Option<&str>| {
        canary.failures().any(|f| {
            let s = f.subject.to_string();
            s.contains(subject)
                && f.metric.as_deref() == Some(metric)
                && f.what.contains(metric)
                && label.is_none_or(|l| f.what.contains(l))
        })
    };
    assert!(
        named("ObsCanary", "sigillr_not_a_metric_total", None),
        "{canary}"
    );
    assert!(
        named("obs-canary#1", "sigillr_not_a_metric_total", None),
        "{canary}"
    );
    assert!(
        named(
            "obs-canary#2",
            "sigillr_lookups_total",
            Some("no_such_label")
        ),
        "{canary}"
    );
    assert!(!canary.passed());
    drop(run.server);
}

/// R-3. Given a Grafana address and a token, the same checks run against it and no container
/// starts; the token appears in no report text, and a wrong token is one `Unauthorized` finding.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs docker: otel-lgtm"]
async fn observability_check_runs_against_given_grafana() {
    let run = running().await;
    let preload = check_local(&run.lgtm, local_input(repo_dashboards(), Vec::new())).await;
    show(
        "observability_check_runs_against_given_grafana (preload)",
        &preload,
    );
    assert!(preload.passed(), "{preload}");

    let admin = Grafana::new(run.lgtm.local_target()).expect("client");
    let token = admin
        .create_viewer_token("obs-check-viewer")
        .await
        .expect("viewer token");
    let containers = our_containers();
    let input = CheckInput {
        dashboards: repo_dashboards(),
        rules: repo_rules(),
        gaps: repo_gaps(),
        window: LOCAL_WINDOW,
        driven: None,
    };
    let report = check_given(
        GrafanaTarget {
            url: run.lgtm.grafana.clone(),
            auth: Auth::Bearer(token.clone()),
        },
        input.clone(),
    )
    .await
    .expect("remote check runs");
    show("observability_check_runs_against_given_grafana", &report);
    assert_eq!(report.mode, "remote");
    assert!(report.passed(), "{report}");
    assert!(
        report.elapsed <= REMOTE_BUDGET,
        "the remote check took {}s",
        report.elapsed.as_secs()
    );
    assert_eq!(
        our_containers(),
        containers,
        "the remote check started a container"
    );
    let secret = token.expose();
    assert!(!format!("{report}").contains(secret));
    assert!(!format!("{report:?}").contains(secret));

    let wrong = "glsa_wrong_0000000000000000000000000000_00000000";
    let refused = check_given(
        GrafanaTarget {
            url: run.lgtm.grafana.clone(),
            auth: Auth::Bearer(Secret::new(wrong)),
        },
        input,
    )
    .await
    .expect("a report, not an error");
    show_expected_failure(
        "observability_check_runs_against_given_grafana (wrong token)",
        "a Grafana token it was not given",
        &refused,
    );
    assert_eq!(refused.findings.len(), 1, "{refused}");
    let f = &refused.findings[0];
    assert_eq!(f.level, Level::Fail);
    assert_eq!(f.subject, Subject::Scenario);
    assert!(f.what.contains("refused the credentials"), "{refused}");
    assert!(!format!("{refused}").contains(wrong));
    assert!(!format!("{refused:?}").contains(wrong));
    assert_eq!(our_containers(), containers);
    drop(run.server);
}

/// `SIGILLR_OBS_WINDOW`: `1h` by default; `<n>h`, `<n>m` or `<n>s`.
fn remote_window() -> Duration {
    let raw = std::env::var("SIGILLR_OBS_WINDOW").unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Duration::from_secs(3600);
    }
    let (n, unit) = raw.split_at(raw.len() - 1);
    let n: u64 = n
        .parse()
        .unwrap_or_else(|_| panic!("SIGILLR_OBS_WINDOW={raw}: use <n>h, <n>m or <n>s"));
    match unit {
        "h" => Duration::from_secs(n * 3600),
        "m" => Duration::from_secs(n * 60),
        "s" => Duration::from_secs(n),
        _ => panic!("SIGILLR_OBS_WINDOW={raw}: use <n>h, <n>m or <n>s"),
    }
}

/// The operator's entry (`make obs-check-remote`): the repository's dashboards, rules and known
/// gaps against the Grafana `SIGILLR_OBS_GRAFANA_URL` names, with a Viewer token.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Grafana: SIGILLR_OBS_GRAFANA_URL"]
async fn check_given_grafana_from_env() {
    let target = target_from_env().unwrap_or_else(|e| panic!("{e}"));
    let input = CheckInput {
        dashboards: repo_dashboards(),
        rules: repo_rules(),
        gaps: repo_gaps(),
        window: remote_window(),
        driven: None,
    };
    let report = check_given(target, input)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    show("check_given_grafana_from_env", &report);
    assert!(report.passed(), "{report}");
}

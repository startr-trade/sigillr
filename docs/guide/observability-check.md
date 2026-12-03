# The observability check

Sigillr ships two Grafana dashboards (`deploy/dashboards/service-health.json` and
`deploy/dashboards/release-view.json`) and a Prometheus rules file
(`deploy/alerts/sigillr.rules.yaml`). A dashboard panel or an alert that reads a metric nothing
emits fails silently in production. The observability check proves both against a running
instance:

- every panel's query of both dashboards returns data;
- every panel and every alert rule reads only metrics the instance emits, with the labels it reads
  them by;
- every alert rule's expression parses.

## Local mode: `make obs-check`

`make obs-check` starts Grafana's one-container stack (`grafana/otel-lgtm` 0.36.0, pinned by
digest in `crates/sigillr/tests/all/obs/lgtm.rs`: Grafana, Prometheus, Loki, Tempo and an
OpenTelemetry collector), runs a Sigillr instance that exports its metrics to it over OTLP/gRPC,
sends scripted sign-ups and lookups, uploads both dashboards and reads them back, and checks them
and the rules. It runs three tests, one stack at a time:

| Test | Proves |
|---|---|
| `dashboards_show_data_from_running_instance` | every panel shows data from the running instance |
| `alert_rules_read_only_emitted_metrics` | the rules read only emitted metrics, and a canary rule and dashboard that read what is not emitted fail |
| `observability_check_runs_against_given_grafana` | the remote mode, run against the local stack with a Viewer token |

It needs Docker, the pinned image (`docker pull` the digest in `lgtm.rs`; about 1.5 GB to
download, 4 GB on disk) and about 2 GB of free memory, plus PostgreSQL as `make test-pg` does
(`SIGILLR_TEST_DATABASE_URL`, or a container it starts). The stack binds 127.0.0.1 only. Its
containers carry the label `sigillr-test=observability` and are removed afterwards, whatever the
result. `make ci` runs it after `make test-pg`, and CI runs it as its own job, `observability`.
The stack is started with Grafana's anonymous access turned off (`GF_AUTH_ANONYMOUS_ENABLED=false`;
the image grants anonymous Admin), so its API needs a credential, as a real Grafana does. Its
metrics, logs and traces pipeline is left as the image ships it.

## Remote mode: `make obs-check-remote`

Against a Grafana you name, such as Provr's live one, the same checks run and no container
starts:

```sh
export SIGILLR_OBS_GRAFANA_URL=https://grafana.example.org
export SIGILLR_OBS_GRAFANA_TOKEN_FILE=~/.config/sigillr/grafana-viewer.token
make obs-check-remote
```

| Variable | Default | Meaning |
|---|---|---|
| `SIGILLR_OBS_GRAFANA_URL` | required | The Grafana to check. It must be `https` unless the host is loopback, so the token never travels in cleartext. |
| `SIGILLR_OBS_GRAFANA_TOKEN_FILE` | unset | A file holding the token; read first, trimmed. |
| `SIGILLR_OBS_GRAFANA_TOKEN` | unset | The token, used when no file is given. |
| `SIGILLR_OBS_WINDOW` | `1h` | How far back to look (`<n>h`, `<n>m` or `<n>s`). Local mode always uses `5m`. |
| `SIGILLR_OBS_DATASOURCE_PROMETHEUS`, `_LOKI`, `_TEMPO` | unset | The uid of the datasource to use, when Grafana's default or only one of that type is not it. |

A **Viewer** service-account token is enough: remote mode only reads (`GET`s, and
`POST /api/ds/query`, which runs queries and changes nothing). The token goes only into the
`Authorization` header; it is never printed or logged.

Remote mode finds each repository dashboard on the target by its uid and checks the copy it
finds. A copy whose panels differ from the repository's is a `NOTE`, not a failure. The alert
rules are always the repository's `deploy/alerts/sigillr.rules.yaml`, checked against the target's
Prometheus; the check never reads the target's ruler.

## Reading the report

The report is printed to stderr, one line per finding, then a summary line and the gate line:

```text
FAIL panel sigillr-service-health#3 "Lookups per minute by key and result": query returned no data in the last 5m
FAIL rule sigillr-second-factor/KmsErrors: metric sigillr_kms_errors_total has no series
GAP  rule sigillr-revocation/CaStatusUnknown: metric sigillr_ca_status_unknown_keys has no series (known gap, closed by FEAT-017)
NOTE panel sigillr-service-health#2 "Revocations per minute by who revoked": metric sigillr_revocations_total stayed 0 (not driven by the scenario)
obs-check: fail (2 fail, 1 gap, 1 note) in 84s
gate dashboards-provisioned: refused (missing: sigillr_ca_status_unknown_keys)
```

- **`FAIL`** names the panel (`<dashboard uid>#<panel id> "<title>"`) or rule (`<group>/<alert>`)
  and the metric or label at fault. Any `FAIL` fails the check.
- **`GAP`** is a metric a panel or rule reads that has no series, listed in `known-gaps.yaml` as
  `missing`, with the item that closes it. It does not fail the check, but it refuses the release
  gate.
- **`NOTE`** is worth knowing and never a failure. It says one of: the metric "stayed 0" (the
  scripted traffic does not drive it: a revocation, a KMS error); the metric has "no sample" over
  the window although its series exists (the check cannot tell whether the scenario moved it); or
  a remote dashboard differs from the repository's copy. A query that fails (a transport or query
  error) is a `FAIL` naming the metric and the error text, not a note. A gauge the scenario
  declares (for example `sigillr_registry_verified`) is checked against its value on a healthy
  instance (1) and fails the run if it never reads that value.
- `obs-check: pass|fail (n fail, n gap, n note) in <s>s` sums it up.
- `gate dashboards-provisioned: ok`, or `refused (missing: …)`, says whether the run counts as
  evidence for the release gate.

A run headed `=== <name>: EXPECTED TO FAIL ===` is a canary: the check is shown refusing input it
must refuse (a rule and a dashboard that read metrics that do not exist, or a Grafana token it was
not given). Every line up to `=== end of the expected failure ===` is marked `  | ` and is not the
job's result.

### What the scripted traffic does not drive

The scenario signs up, looks up, rebuilds the index and waits for the packing pass. The panels (`<dashboard uid>#<panel id>`)
and rules (`<group>/<alert>`) below read a metric it leaves at 0, so their `stayed 0` or
`no sample` note is expected.

| Panel or rule | Needs |
|---|---|
| `sigillr-release-view#4` | a revocation |
| `sigillr-service-health#2` | a revocation |
| `sigillr-service-health#9` | a CA hold |
| `sigillr-revocation/CaHoldsSurge` | CA holds |
| `sigillr-audit/SigillrAuditBacklog` | an audit upload backlog |
| `sigillr-registry/RegistryRehashStale` | a registry rehash |
| `sigillr-service-health#24` | requests waiting for a database connection |
| `sigillr-capacity/SigillrDbPoolWaiting` | requests waiting for a database connection |
| `sigillr-service-health#25` | a second-factor hash in progress |
| `sigillr-capacity/SigillrSlowHashSaturated` | second-factor hashes in progress |
| `sigillr-second-factor/KmsErrors` | a failing Transit engine |
| `sigillr-revocation/CaStatusUnknown` | a key whose CA status cannot be fetched |
| `sigillr-disable/DisableOverdue` | a disable past its deadline that the finaliser has not completed |
| `sigillr-moderation/ReportsLeftOpen` | a report left open past the threshold |
| `sigillr-service-health#28` | an impersonation report |
| `sigillr-service-health#29` | an impersonation report |
| `sigillr-service-health#26` | an index build over a registry that holds identities (the scenario's build runs at start, on an empty registry) |

Local mode reads this table: a quiet panel or rule it does not list fails the run, and so does a
row that showed data or names no shipped panel or rule. The archtest
`guide_not_driven_list_matches_dashboards_and_rules` checks the ids without Docker.

## Known gaps: `deploy/observability/known-gaps.yaml`

Some metrics the dashboards or rules read are not recorded yet. Each such metric is listed with
the item whose task closes it:

```yaml
gaps:
  - metric: sigillr_kms_errors_total
    recorder: kms_error
    kind: uncalled
    closed_by: FEAT-032
```

- `kind: uncalled` means the instrument exists, and is primed to 0 so its series exists, but no
  code calls its recorder yet. The archtest `telemetry_recorders_have_callers` fails when a
  recorder has no caller and no entry, and when a listed recorder gains a caller, so the item that
  wires it removes its entry.
- `kind: missing` means no instrument defines the metric yet, so it has no series. The check
  reports it as `GAP`, and fails with "known gap now closed: remove the entry" once the metric
  appears.

## The release gate

The release gate `dashboards-provisioned` takes a pass of `make obs-check` on the release commit
as its evidence (or the `observability` CI job on the pushed main), recorded with
`kanbanr gate record dashboards-provisioned`. A pass counts only when the last line reads
`gate dashboards-provisioned: ok`: open `uncalled` entries are allowed, and any `missing` entry
refuses the gate until its item lands.

## The release view and resource attributes

Sigillr exports `service.version` and `service.instance.id` as OpenTelemetry resource
attributes. The release view groups by `service_version` and the instance count by
`service_instance_id`, so those panels need the Prometheus to carry the resource attributes as
labels on every series. The pinned `grafana/otel-lgtm` stack does this (it promotes
`service_version`, `service_instance_id` and `service_name`), and its first run confirmed that
every release-view panel returns data there.

A Prometheus that does not promote resource attributes keeps them only on one `target_info`
series per instance, with `job` set from `service.name` and `instance` from
`service.instance.id`. Against such a Grafana, `make obs-check-remote` reports
`metric sigillr_lookups_total has no label service_version` for each of those panels. The fix is
to read the attribute from `target_info`, joined on `job` and `instance`:

```promql
sum by (service_version, result) (
  rate(sigillr_lookups_total[5m]) * on (job, instance) group_left (service_version) target_info
) * 60
```

The check follows such a join: it expects `service_version` on `target_info`, not on the joined
metric.

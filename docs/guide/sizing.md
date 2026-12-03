# Sizing and capacity

How much CPU, memory and disk an instance needs, the figures that sizing rests on, the alerts
that watch the same figures once the instance runs, and how to measure a cluster of your own.

## Where the figures come from

Every figure below is measured on the deployment's own shape: an arm64 node, the registry and
PostgreSQL on network block volumes, PostgreSQL 17 in the instance's namespace, and the service
sized as in "Sizing". `scripts/measure-cluster.sh` runs each figure and writes one line per
figure to a results file: its value, threshold, verdict, where it was measured and when.

A figure marked **gate** must pass before a public instance goes live. A **record** figure is
written down and compared with its budget; a miss names the item that owns it. Thresholds come
from the budgets in the architecture pages wherever one exists (lookups 25 and 30 ms,
registration 250 ms, an index apply 50 ms, the recovery hash 100 ms, a handshake 10 ms, a token
rotation 20 ms). Where none exists, the threshold was set from the first cluster run with
headroom.

A row says "not yet measured" until a run has measured it; its "Measured on" and "Date" cells are
then `-`. The rows F-10, F-11, F-12, F-14, F-17, F-21 and F-22 show the figures of the benches of
the measurement set, run on 2026-12-03 on the arm64 node of the test cluster at the sizes the row
states (at most 10,000 identities); what they leave out (a million identities, the start of the
service) and every other row are not yet measured. No row is measured on the public instance.

## Figures

| Id | Figure | Value | Threshold | Verdict | Measured on | Date |
|---|---|---|---|---|---|---|
| F-01 | Key lookup, found, 200/s paced (p95) | not yet measured | ≤ 25 ms (gate) | - | - | - |
| F-02 | user_id lookup, found, 200/s paced (p95) | not yet measured | ≤ 30 ms (gate) | - | - | - |
| F-03 | Key lookup, not found, 200/s paced (p95) | not yet measured | ≤ 25 ms (gate) | - | - | - |
| F-04 | Lookup capacity, 32 connections unpaced | not yet measured | ≥ 600/s, no error (gate) | - | - | - |
| F-05 | PostgreSQL CPU per lookup | not yet measured | ≤ 1 ms (record) | - | - | - |
| F-06 | Registration, one at a time (p95) | not yet measured | ≤ 250 ms (gate) | - | - | - |
| F-07 | Registration, four in flight | not yet measured | ≥ 15/s and p95 ≤ 250 ms (gate) | - | - | - |
| F-08 | Registry commit during F-07 (p95) | not yet measured | ≤ 100 ms (gate) | - | - | - |
| F-09 | Registry writer busy ratio, peak during F-07 | not yet measured | none: feeds the alert (record) | - | - | - |
| F-10 | Index rebuild at start, per identity | bench `rebuild_at_size` at 10,000 identities: 4.19 s, 0.42 ms per identity; the start of the service and a million identities not measured | 0.6 ms, 10 min at 10^6 (record) | record, below the budget's size | arm64 node of the test cluster, bench Job | 2026-12-03 |
| F-11 | Index benches: apply one commit (p95); the rebuild at 10^6, measured from the bench registry | apply 53.1 ms at 10,000 identities; rebuild not measured at 10^6 | apply ≤ 50 ms (gate); rebuild 10 min (record) | apply: miss (owner FEAT-012); rebuild: not measured at 10^6 | arm64 node of the test cluster, bench Job | 2026-12-03 |
| F-12 | Store benches: register (p95); chain and rehash extrapolated to 10^6 | at 10,000 identities: register 45.7 ms, chain 1.99 s, rehash 3.57 s; not extrapolated | register ≤ 250 ms (gate); chain 120 s, rehash 300 s (record) | record, below the budget's size | arm64 node of the test cluster, bench Job | 2026-12-03 |
| F-13 | Second-factor confirm: in sequence (p95); four at once | not yet measured | ≤ 1 s; four at once ≤ 2 s and ≤ 512 MiB working set (gate) | - | - | - |
| F-14 | Recovery-code hash (p95) | 31.8 ms | ≤ 100 ms (gate) | pass | arm64 node of the test cluster, bench Job | 2026-12-03 |
| F-15 | Recovery with a code (p95) | not yet measured | ≤ 250 ms (record) | - | - | - |
| F-16 | mTLS handshake, one in flight (p95); server CPU per handshake | not yet measured | ≤ 10 ms; ≤ 2 ms CPU (gate) | - | - | - |
| F-17 | Token issue and refresh (CPU part); token rotation (p95) | code exchange 0.245 ms, userinfo 0.338 ms, refresh 0.221 ms; rotation 3.12 ms | ≤ 5 ms each; rotation ≤ 20 ms (gate) | pass | arm64 node of the test cluster, bench Job | 2026-12-03 |
| F-18 | Start: restart with the volume attached; scale from zero | not yet measured | restart ≤ 10 s (gate); scale from zero (record) | - | - | - |
| F-19 | Volume use: bytes and inodes per identity | not yet measured | inode headroom ≥ 10 × the identities held (record) | - | - | - |
| F-20 | Pool and slow-hash waits during F-04, F-07 and F-13 | not yet measured | index pool waiting = 0 at F-01's load (gate) | - | - | - |
| F-21 | Registry objects at 10^6 identities, packed with deltas (`pack_space_at_size`) | at 1,000 identities: 2,285 bytes per identity (2,284,640 bytes); not measured at 10^6 | ≤ 4 GiB (record) | record, below the budget's size | arm64 node of the test cluster, bench Job | 2026-12-03 |
| F-22 | Merge of 500,000 objects: time; memory above the process (`pack_merge_at_size`) | at 1,000 identities (16,006 objects): 1.21 s, 31.9 MiB; not measured at 500,000 objects | ≤ 5 min and ≤ 256 MiB (record) | record, below the budget's size | arm64 node of the test cluster, bench Job | 2026-12-03 |

Container CPU throttling and working set are the kubelet's figures, not the service's: read them
from the node (`kubectl get --raw /api/v1/nodes/<node>/proxy/stats/summary`). The alerts below
are the service's side.

## Sizing

For one shared arm64 node (3815m CPU and about 13 GB allocatable, with other sites on it).
Requests reserve what the run needs. The service and PostgreSQL have **no CPU limit**: the first
cluster run showed that a CPU limit, not the work, set the lookup p95 (throttling in 100 ms
periods), and neighbours stay protected by their own requests. Memory limits stay, since memory
cannot be taken back.

| Workload | CPU request / limit | Memory request / limit | Behind it |
|---|---|---|---|
| Deployment `sigillr` (1 replica, `Recreate`) | 500m / none | 256Mi / 768Mi | 230–380m at 650–1000 lookups/s; 500m during confirms; 376 MiB peak with four confirms at once (limit = 2 × peak) |
| Job `sigillr-migrate` | 100m / none | 128Mi / 512Mi | runs before the service; the index pre-build's cost is in PostgreSQL |
| Job `registry-init` (development only) | 50m / none | 64Mi / 256Mi | one commit |
| PostgreSQL 17 (yours, in the namespace) | 500m / none | 256Mi / 1Gi | about 0.75 ms of CPU per lookup; 53–70 MiB working set |
| OpenBao (Transit) | 50m / none | 64Mi / 256Mi | 13 ms per seal |
| Deployment `sigillr-audit-store` (`audit_store`, 1 replica, `Recreate`) | 50m / none | 64Mi / 256Mi | versitygw, about 11 MiB when idle; at most one 1 MiB upload per batch |
| Job `sigillr-audit-store-init` (each release, seconds) | 50m + 10m / none | 32Mi + 16Mi / 128Mi | one `init-bucket` run and the store's two users |
| otel-lgtm (`observability_lgtm`) | 200m / none | 512Mi / 1Gi | Grafana's all-in-one metrics stack; a 50Gi claim |
| Measurement pods (only during a run) | as `deploy/measure` sets them | | |

- **Replicas:** one, with the `Recreate` strategy (a single registry writer). A reschedule waits
  11–47 s for the block volume to attach to the new node.
- **Pools:** `SIGILLR_INDEX_MAX_CONNECTIONS` 10 and `SIGILLR_PRIVATE_MAX_CONNECTIONS` 5 (the
  defaults). F-20 checks that nobody waits for the index pool at the paced load. PostgreSQL's
  own `max_connections` (100) covers both pools, the migrate Job and the bench database.
- **Slow hashes:** `SIGILLR_SLOW_HASH_CONCURRENCY` 2 (the default). Argon2id at m=19456 KiB,
  t=2, p=1 took about 39 ms per hash on the ARM core, inside the recovery budget (F-14).
- **Registry volume:** 50Gi on `oci-bv`, the class's smallest size, performance class Balanced.
  Before the registry is packed, ext4's one inode per 16 KiB gives about 3.3 M inodes on 50 GiB,
  about 180,000 identities at 18 loose files each: watch `df -i` on the volume until packing is
  deployed (F-19).
- **PostgreSQL volume:** 50Gi on `oci-bv`; about 20 KB per identity across both databases.
- **Audit store volume** (`audit_store`): the module's default is 50Gi (`audit_store_volume_size`);
  the public instance uses **200Gi** on `oci-bv`. The store keeps one file per object, so inodes
  bound it before bytes do. With the store on, the module sets `SIGILLR_AUDIT_BATCH_MAX_AGE` to
  60 s: at most 1,440 objects a day, about 6.3 years of objects on 50Gi (ext4's one inode per
  16 KiB, about 3.3 M inodes), and four times that on 200Gi, which outlasts the seven-year
  retention. Watch `df -i /vgw` in the store's pod
  ([the audit store in the namespace](running.md#the-audit-store-in-the-namespace)).

The OpenTofu module takes this sizing as variables. Their defaults are the shipped manifests'
values, so an apply without them changes nothing:

| Variable | Default | Measured value for one arm64 node |
|---|---|---|
| `server_resources` | requests 100m / 128Mi, limit 512Mi | requests 500m / 256Mi, limit 768Mi |
| `migrate_resources` | requests 100m / 128Mi, limit 512Mi | the same |
| `registry_volume_size` | `1Gi` | `50Gi` |
| `registry_storage_class` | `""` (the cluster's default) | `oci-bv` |
| `audit_store_resources` | requests 50m / 64Mi, limit 256Mi | the same |
| `audit_store_volume_size` | `50Gi` | `200Gi` |
| `audit_store_storage_class` | `""` (the cluster's default) | `oci-bv` |

`deploy/tofu/envs/example/terraform.tfvars.example` has the measured values as a commented
block. `observability_lgtm = true` runs otel-lgtm in the namespace and sends the service's
metrics to it; nothing leaves the namespace, and Grafana is reached with
`kubectl port-forward svc/otel-lgtm 3000`.

## Alerts

The rule group `sigillr-capacity` of `deploy/alerts/sigillr.rules.yaml` watches the same
figures; the "Capacity" row of the service-health dashboard shows them. All are warnings. This
table is the one statement of their thresholds: the rules file must match it. Until the
measurement run sets them, they are provisional; afterwards each is the larger of the budget
and three times the measured paced p95, rounded up to a histogram boundary.

| Alert | Threshold | For | Fires when |
|---|---|---|---|
| `SigillrLookupSlow` | 0.1 | 15m | the p95 of key and user_id lookups is over 0.1 s |
| `SigillrTokenSlow` | 0.25 | 15m | the p95 of `/oauth2/token` is over 0.25 s |
| `SigillrServerErrors` | 0.01 | 10m | more than 1 % of requests answer 5xx, with more than 0.1 requests a second |
| `SigillrRegistryCommitSlow` | 0.25 | 15m | the p95 of a registry commit is over 0.25 s |
| `SigillrRegistryWriterBusy` | 0.5 | 10m | the registry writer is held more than half the time, so writes queue |
| `SigillrDbPoolWaiting` | 0.5 | 10m | callers wait for a database connection, on average over 10 minutes |
| `SigillrSlowHashSaturated` | 0.9 | 10m | the slow-hash permits are in use more than 90 % of the time |

The metrics behind them: `sigillr_http_server_duration_seconds` (by `host`, `route` group and
`status` class), `sigillr_registry_commit_duration_seconds`, `sigillr_db_pool_connections`,
`sigillr_db_pool_waiting` and `sigillr_db_pool_max` (by `database`), and
`sigillr_slow_hash_in_use` and `sigillr_slow_hash_limit`.

## Measuring a cluster yourself

Measure on a namespace you can lose, never the live one, and on a shared cluster only with the
cluster owner's go-ahead: the run loads the node for about an hour. Label the namespace first;
the script refuses any other, and `default`:

```sh
kubectl label namespace sigillr-test sigillr.dev/measure=allowed
export SIGILLR_MEASURE_NAMESPACE=sigillr-test
make image-arm64 bench-arm64   # then push both test images to your registry
```

Then run the steps one at a time, with no other heavy job on the node:

| Step | Does |
|---|---|
| `check [--through <balancer address>] [--audit-bucket <url>]` | read-only cluster checks C-1 to C-6 ([Checking the cluster](running.md#checking-the-cluster)) |
| `deploy` | applies `deploy/measure` (the load pod, a temporary metrics stack, the bench scratch volume) |
| `start` | F-10 and F-18 (it drops the index schema and restarts the service) |
| `def-026` | the registry packing steps of the same session (their figures are the packing item's) |
| `lookups` | F-01 to F-05 |
| `registrations` | F-06 to F-09 |
| `second-factor` | F-13 and F-15 (needs the development OpenBao) |
| `handshakes` | F-16 |
| `benches` | the bench Job at sizes 1000 and 10000: F-11, F-12, F-14, F-17 |
| `bench-set <class>` | every bench of `deploy/measure/bench-set.txt` of the class (`quick`, `pg`, `sized` or `large`), one Job with one container for each bench: the figures of F-10, F-11, F-12, F-14, F-17, F-21 and F-22 among them; benches that read fixture files from the source tree (`login`, `sigstore`, `revocation`) are left out with `SIGILLR_MEASURE_BENCH_SKIP` |
| `benches-large` | the bench Job at 100000 for F-11 and F-12 only (about 1.5 h; run it alone), then the index rebuild at 1000000 from the claim `sigillr-measure-registry` when it holds a filled registry: F-11 |
| `storage` | F-19 |
| `waits` | F-20 from the metrics stack |
| `ftr-025` | the pack bench Job at 10000 and 100000, then at 1000000 from the claim `sigillr-measure-registry` when it holds a filled registry: F-21, F-22 |
| `report` | renders `results.tsv` into `report.md` |
| `clean` | removes what `deploy` applied; the service, PostgreSQL and their volumes stay |

Results go to `./measure-results/<date>-<image tag>` (or `SIGILLR_MEASURE_OUT`), with the raw
samples beside them, so every figure can be recomputed. The script creates nothing outside the
namespace. `scripts/measure-cluster.sh selftest` checks the report rendering with no cluster.

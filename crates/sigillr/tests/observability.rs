//! FTR-007: the observability check. The dashboards and alert rules in `deploy/` are proven
//! against a running instance: `make obs-check` (local, needs Docker and the pinned otel-lgtm
//! image) and `make obs-check-remote` (a given Grafana).

mod obs;

//! The one-container Grafana stack (`grafana/otel-lgtm`: Grafana, Prometheus, Loki, Tempo and an
//! OpenTelemetry collector) in docker, for the local mode of the observability check (FTR-007
//! T5). Driven with the `docker` CLI, as `crates/sigillr-audit/tests/support/versitygw.rs` is,
//! never with `testcontainers`. Bound to 127.0.0.1 only; the telemetry pipeline's config is never
//! overridden (decision Q-3). Only Grafana's anonymous access is turned off, so the API needs a
//! credential as a real Grafana does (coordinator, 2026-11-28).

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use url::Url;

use super::grafana::{Auth, Grafana, GrafanaTarget, Secret};

/// `grafana/otel-lgtm` 0.36.0, pinned by digest (B-039); CI pulls the same digest.
pub const IMAGE: &str =
    "grafana/otel-lgtm@sha256:57c04cbd8e7022f32bb84c4ac005d79baf8b08e2c5be44facf11f5f1f9944ba2";

/// The label every container of this harness carries, so `make obs-check` can remove leftovers.
pub const LABEL: &str = "sigillr-test=observability";

const READY_DEADLINE: Duration = Duration::from_secs(120);
const READY_POLL: Duration = Duration::from_secs(1);

/// A running stack; the container is removed on drop, also on panic.
pub struct Lgtm {
    /// `http://127.0.0.1:<port>` (Grafana).
    pub grafana: Url,
    /// `http://127.0.0.1:<port>` (OTLP/gRPC).
    pub otlp_grpc: Url,
    id: String,
}

/// Runs `docker <args>`, panics with its stderr unless it exits 0, and returns its stdout.
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run docker (the observability check needs docker)");
    assert!(
        out.status.success(),
        "docker {args:?}: {}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// The host port `docker port` gives for `inner`.
fn host_port(id: &str, inner: &str) -> u16 {
    let out = docker(&["port", id, inner]);
    out.lines()
        .find(|l| l.starts_with("127.0.0.1:"))
        .or_else(|| out.lines().next())
        .and_then(|l| l.rsplit(':').next())
        .and_then(|p| p.trim().parse().ok())
        .unwrap_or_else(|| panic!("docker port {id} {inner}: {out}"))
}

impl Drop for Lgtm {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", "-v", &self.id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl Lgtm {
    /// Starts the stack and waits until Grafana answers, lists one prometheus, loki and tempo
    /// datasource each, reaches Prometheus through its proxy, and the OTLP port accepts.
    pub async fn start() -> Lgtm {
        let id = docker(&[
            "run",
            "-d",
            "--label",
            LABEL,
            "-p",
            "127.0.0.1::3000",
            "-p",
            "127.0.0.1::4317",
            // Like a real Grafana, the API needs a credential (the image grants anonymous Admin).
            "-e",
            "GF_AUTH_ANONYMOUS_ENABLED=false",
            IMAGE,
        ]);
        let grafana = host_port(&id, "3000/tcp");
        let otlp = host_port(&id, "4317/tcp");
        let lgtm = Lgtm {
            grafana: Url::parse(&format!("http://127.0.0.1:{grafana}")).expect("url"),
            otlp_grpc: Url::parse(&format!("http://127.0.0.1:{otlp}")).expect("url"),
            id,
        };
        lgtm.wait_ready(otlp).await;
        lgtm
    }

    /// Basic `admin`/`admin` (the image's defaults) on loopback http.
    pub fn local_target(&self) -> GrafanaTarget {
        GrafanaTarget {
            url: self.grafana.clone(),
            auth: Auth::Basic {
                user: "admin".to_owned(),
                password: Secret::new("admin"),
            },
        }
    }

    /// The container id.
    pub fn id(&self) -> &str {
        &self.id
    }

    async fn ready(&self, g: &Grafana, otlp: u16) -> Result<(), String> {
        g.health().await.map_err(|e| e.to_string())?;
        let ds = g.datasources().await.map_err(|e| e.to_string())?;
        let mut prom = None;
        for kind in ["prometheus", "loki", "tempo"] {
            let of: Vec<_> = ds.iter().filter(|d| d.kind == kind).collect();
            if of.len() != 1 {
                return Err(format!("{} {kind} datasources", of.len()));
            }
            if kind == "prometheus" {
                prom = Some(of[0].uid.clone());
            }
        }
        let prom = prom.expect("checked");
        g.proxy_get(&prom, "api/v1/status/buildinfo")
            .await
            .map_err(|e| e.to_string())?;
        tokio::net::TcpStream::connect(("127.0.0.1", otlp))
            .await
            .map_err(|e| format!("OTLP port: {e}"))?;
        Ok(())
    }

    async fn wait_ready(&self, otlp: u16) {
        let g = Grafana::new(self.local_target()).expect("loopback client");
        let started = Instant::now();
        let mut last = String::new();
        while started.elapsed() < READY_DEADLINE {
            match self.ready(&g, otlp).await {
                Ok(()) => return,
                Err(e) => last = e,
            }
            tokio::time::sleep(READY_POLL).await;
        }
        let logs = Command::new("docker")
            .args(["logs", "--tail", "50", &self.id])
            .output()
            .map(|o| {
                format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                )
            })
            .unwrap_or_default();
        panic!(
            "otel-lgtm was not ready within {}s (last: {last}); docker logs --tail 50:\n{logs}",
            READY_DEADLINE.as_secs()
        );
    }
}

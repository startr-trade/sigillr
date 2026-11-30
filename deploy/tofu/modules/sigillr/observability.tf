# MNT-008: the public instance's metrics, dashboards and alerts in its own namespace (decision of
# 2026-11-30): Grafana's otel-lgtm container, deploy/k8s/observability/otel-lgtm.yaml, applied
# with observability_lgtm. Sigillr's OTLP exporter is then pointed at it (configmap_generated in
# main.tf). Nothing leaves the namespace; Grafana is reached with `kubectl port-forward`.

locals {
  lgtm = [
    for d in(var.observability_lgtm ? split("\n---\n", replace(file("${local.dir}/observability/otel-lgtm.yaml"),
    "namespace: sigillr\n", "namespace: ${var.namespace}\n")) : []) : yamldecode(d)
  ]
  lgtm_rows = var.observability_lgtm ? {
    OTEL_EXPORTER_OTLP_ENDPOINT = "http://otel-lgtm.${var.namespace}.svc:4317"
  } : {}
}

resource "kubernetes_manifest" "otel_lgtm" {
  count      = length(local.lgtm)
  manifest   = local.lgtm[count.index]
  depends_on = [kubernetes_manifest.namespace]
}

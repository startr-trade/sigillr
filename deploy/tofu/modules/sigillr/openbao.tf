# DEF-027: the Transit engines the module can run: OpenBao for the public instance (variable openbao,
# T13) and the development OpenBao for kind (variable dev_transit).
# The manifests are deploy/k8s/openbao; this file fills in the OCI KMS key, the endpoints and the
# plugin binary's SHA-256 for the nodes' platform. Applied before the Deployment; nothing waits
# for it to be ready, since it is initialised once by hand (docs/guide/running.md).

locals {
  # kms-oci v0.1.1 (openbao-plugins, MPL-2.0): the SHA-256 of the plugin binary per platform, as
  # the release's archives hold it. The OCI artifact itself is pinned by digest in server.hcl.
  kms_oci_plugin_sha256 = {
    "linux/amd64" = "e004f76719bcc5f01430d8a583a3cee7241216d7351f34830774e702b15f391b"
    "linux/arm64" = "bc50d4723f897c81c773599f97203fa99a269ca4e4b512a1cc63a7d2b1d68fde"
  }

  openbao_docs = var.openbao ? [
    for d in split("\n---\n", replace(replace(replace(replace(replace(replace(
      file("${local.dir}/openbao/openbao.yaml"),
      "namespace: sigillr\n", "namespace: ${var.namespace}\n"),
      "openbao.sigillr.svc", "openbao.${var.namespace}.svc"),
      "secretName: openbao-tls\n", "secretName: ${var.openbao_tls_secret}\n"),
      "OCI_KMS_KEY_ID", var.openbao_oci_kms_key_id),
      "OCI_KMS_CRYPTO_ENDPOINT", var.openbao_oci_kms_crypto_endpoint),
      "OCI_KMS_MANAGEMENT_ENDPOINT", var.openbao_oci_kms_management_endpoint)
    ) : replace(d, "KMS_OCI_PLUGIN_SHA256", local.kms_oci_plugin_sha256[var.openbao_platform])
  ] : []

  # The raft volume's size and class from the inputs (a text edit of its one claim template,
  # the last lines of the StatefulSet's document).
  openbao_claim = "        resources:\n          requests:\n            storage: 50Gi"
  openbao_sized = [for t in local.openbao_docs : yamldecode(replace(t, local.openbao_claim,
    "        resources:\n          requests:\n            storage: ${var.openbao_storage_size}${var.openbao_storage_class == "" ? "" : "\n        storageClassName: ${var.openbao_storage_class}"}"
  ))]

  # FTR-023: OpenBao's pods go where the server's do (var.node_selector), so on a mixed cluster
  # they run on the platform openbao_platform pinned the plugin for. Both branches go through
  # yamlencode, as in local.placed.
  openbao = [for d in local.openbao_sized : yamldecode(
    length(var.node_selector) == 0 || d.kind != "StatefulSet" ? yamlencode(d) :
    yamlencode(merge(d, { spec = merge(d.spec, { template = merge(d.spec.template, {
    spec = merge(d.spec.template.spec, { nodeSelector = var.node_selector }) }) }) }))
  )]
}

resource "kubernetes_manifest" "openbao" {
  count      = length(local.openbao)
  manifest   = local.openbao[count.index]
  depends_on = [kubernetes_manifest.namespace]

  lifecycle {
    precondition {
      condition     = !(var.openbao && var.dev_transit)
      error_message = "openbao and dev_transit cannot both be on: pick the public engine or the development one."
    }
    precondition {
      condition     = !var.openbao || alltrue([for v in [var.openbao_oci_kms_key_id, var.openbao_oci_kms_crypto_endpoint, var.openbao_oci_kms_management_endpoint] : length(trimspace(v)) > 0])
      error_message = "openbao needs openbao_oci_kms_key_id, openbao_oci_kms_crypto_endpoint and openbao_oci_kms_management_endpoint (Oracle's key service unseals it)."
    }
  }
}

# DEF-027, development only: the in-memory OpenBao, ready before the Deployment starts.
resource "kubernetes_manifest" "dev_transit" {
  count      = length(local.dev_transit)
  manifest   = local.dev_transit[count.index]
  depends_on = [kubernetes_manifest.namespace]

  dynamic "wait" {
    for_each = local.dev_transit[count.index].kind == "Deployment" ? [1] : []
    content {
      rollout = true
    }
  }

  lifecycle {
    precondition {
      condition     = !var.dev_transit || var.dev_postgres
      error_message = "dev_transit is development only and needs dev_postgres."
    }
  }
}

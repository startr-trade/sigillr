# Applies the plain manifests of deploy/k8s with the release's image tag (FEAT-023, ADR-0009,
# ADR-0027). Order: namespace, ConfigMap, PVC, then the migration Job, which must complete before
# the Deployment and Service are applied (B-065).

locals {
  dir = (var.manifest_dir == "" ? "${path.module}/../../../k8s" :
  startswith(var.manifest_dir, "/") ? var.manifest_dir : "${path.root}/${var.manifest_dir}")

  # Each manifest with the IMAGE_TAG sentinel, the namespace and the TLS Secret name filled in.
  raw = {
    for name in ["configmap", "pvc", "migrate-job", "deployment", "service"] :
    name => replace(replace(replace(replace(replace(replace(
      file("${local.dir}/${name}.yaml"),
      "IMAGE_TAG", var.image_tag),
      "namespace: sigillr\n", "namespace: ${var.namespace}\n"),
      "secretName: sigillr-tls\n", "secretName: ${var.tls_secret_name}\n"),
      "secretName: sigillr-login-tls\n", "secretName: ${var.login_tls_secret_name}\n"),
      "secretName: sigillr\n", "secretName: ${var.secret_name}\n"),
    "secretKeyRef: { name: sigillr,", "secretKeyRef: { name: ${var.secret_name},")
  }
  doc = { for name, text in local.raw : name => yamldecode(text) }

  configmap = merge(local.doc["configmap"], {
    data = merge(local.doc["configmap"].data, {
      SIGILLR_PUBLIC_ORIGIN = var.public_origin
      SIGILLR_CERT_ORIGIN   = var.login_origin
    })
  })

  # The condition picks between two lists of strings: two tuples of different length do not unify.
  dev_postgres = [
    for d in(var.dev_postgres ? split("\n---\n", replace(file("${local.dir}/dev/postgres.yaml"),
    "namespace: sigillr\n", "namespace: ${var.namespace}\n")) : []) : yamldecode(d)
  ]
}

resource "kubernetes_manifest" "namespace" {
  manifest = merge(yamldecode(file("${local.dir}/namespace.yaml")), {
    metadata = merge(yamldecode(file("${local.dir}/namespace.yaml")).metadata, { name = var.namespace })
  })
}

resource "kubernetes_manifest" "configmap" {
  manifest   = local.configmap
  depends_on = [kubernetes_manifest.namespace]
}

resource "kubernetes_manifest" "pvc" {
  manifest   = local.doc["pvc"]
  depends_on = [kubernetes_manifest.namespace]
}

resource "kubernetes_manifest" "dev_postgres" {
  count      = length(local.dev_postgres)
  manifest   = local.dev_postgres[count.index]
  depends_on = [kubernetes_manifest.namespace]

  dynamic "wait" {
    for_each = local.dev_postgres[count.index].kind == "Deployment" ? [1] : []
    content {
      rollout = true
    }
  }
}

# The Job's name carries the release; it must complete before the new version rolls out.
resource "kubernetes_manifest" "migrate" {
  manifest = local.doc["migrate-job"]
  # The Job controller adds its own labels and selector.
  computed_fields = ["metadata.labels", "metadata.annotations", "spec.selector", "spec.template.metadata.labels"]

  wait {
    condition {
      type   = "Complete"
      status = "True"
    }
  }

  timeouts {
    create = "5m"
    update = "5m"
  }

  depends_on = [
    kubernetes_manifest.configmap,
    kubernetes_manifest.pvc,
    kubernetes_manifest.dev_postgres,
  ]
}

resource "kubernetes_manifest" "deployment" {
  manifest   = local.doc["deployment"]
  depends_on = [kubernetes_manifest.migrate]
}

resource "kubernetes_manifest" "service" {
  manifest   = local.doc["service"]
  depends_on = [kubernetes_manifest.migrate]
}

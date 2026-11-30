# Applies the plain manifests of deploy/k8s with the release's image tag (FEAT-023, ADR-0009,
# ADR-0027). Order: namespace, ConfigMaps, PVCs (the server's and the migration Job's own), then (development only) the registry-init Job, then
# the migration Job; both must complete before the Deployment and Service are applied (B-065).
# Without `dev_postgres` nothing initialises a registry: the operator runs `sigillr registry init`
# once by hand (FEAT-023 T15).

locals {
  # Development only: the registry-init Job, read and applied only with dev_postgres on.
  dev_files = [for n in ["dev/registry-init"] : n if var.dev_postgres]

  dir = (var.manifest_dir == "" ? "${path.module}/../../../k8s" :
  startswith(var.manifest_dir, "/") ? var.manifest_dir : "${path.root}/${var.manifest_dir}")

  # Each manifest with the IMAGE_TAG sentinel, the namespace and the TLS Secret name filled in.
  raw = {
    for name in concat(["configmap", "pvc", "sync-configmap", "migrate-pvc", "migrate-job", "deployment", "service"], local.dev_files) :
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

  # Development only: empty unless dev_postgres is on.
  registry_init = [for n in local.dev_files : local.doc[n]]

  # MNT-004: with dev_postgres the database runs in the instance's own namespace, on the same
  # node class, reached only through the NetworkPolicy with SCRAM passwords: TLS is off for both
  # databases and the two CA file keys are dropped (a CA file is refused while TLS is off).
  configmap = merge(local.doc["configmap"], {
    data = merge(
      { for k, v in local.doc["configmap"].data : k => v if !(var.dev_postgres && endswith(k, "_DATABASE_CA_FILE")) },
      {
        SIGILLR_PUBLIC_ORIGIN = var.public_origin
        SIGILLR_CERT_ORIGIN   = var.login_origin
      },
      var.dev_postgres ? {
        SIGILLR_INDEX_DATABASE_TLS   = "off"
        SIGILLR_PRIVATE_DATABASE_TLS = "off"
      } : {},
    )
  })

  # FTR-008: what the migration Job's `sigillr sync` reads. All public: the clone address, the
  # pinned origin, the in-cluster host to connect to, the pinned signers and the CA.
  sync_configmap = merge(local.doc["sync-configmap"], {
    data = merge(local.doc["sync-configmap"].data, {
      SIGILLR_SYNC_UPSTREAM   = "${var.public_origin}/registry.git"
      SIGILLR_SYNC_INSTANCE   = var.public_origin
      SIGILLR_SYNC_CONNECT_TO = "sigillr.${var.namespace}.svc.cluster.local:443"
      allowed_signers         = var.registry_allowed_signers
      "ca.pem"                = var.sync_ca_pem
    })
  })

  # FTR-008: the Job's own claim for its verified copy; never the server's volume.
  migrate_copy = merge(local.doc["migrate-pvc"], {
    spec = merge(local.doc["migrate-pvc"].spec, {
      resources = { requests = { storage = var.migrate_copy_size } }
    }, var.migrate_copy_storage_class == "" ? {} : { storageClassName = var.migrate_copy_storage_class })
  })

  # MNT-006: PostgreSQL admits only Sigillr's pods. Applied with the development PostgreSQL (its
  # own label), or for an operator's database pods in the namespace named by
  # var.database_pod_labels; empty and without dev_postgres, the database is outside the
  # namespace and the operator restricts it (docs/guide/running.md).
  database_pod_labels = (length(var.database_pod_labels) > 0 ? var.database_pod_labels :
  var.dev_postgres ? { "app.kubernetes.io/name" = "postgres" } : {})
  networkpolicy_doc = yamldecode(replace(file("${local.dir}/networkpolicy.yaml"),
  "namespace: sigillr\n", "namespace: ${var.namespace}\n"))
  networkpolicy = [for l in [local.database_pod_labels] : merge(local.networkpolicy_doc, {
    spec = merge(local.networkpolicy_doc.spec, { podSelector = { matchLabels = l } })
  }) if length(l) > 0]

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

resource "kubernetes_manifest" "sync_configmap" {
  manifest   = local.sync_configmap
  depends_on = [kubernetes_manifest.namespace]
}

# Binds when the Job's pod is scheduled (WaitForFirstConsumer storage), so no wait here. It is
# owned by no Job: the copy survives from one release's Job to the next.
resource "kubernetes_manifest" "migrate_copy" {
  manifest   = local.migrate_copy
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

# MNT-006: the NetworkPolicy in front of PostgreSQL, when the database's pods are in the namespace.
resource "kubernetes_manifest" "networkpolicy" {
  count      = length(local.networkpolicy)
  manifest   = local.networkpolicy[count.index]
  depends_on = [kubernetes_manifest.namespace]
}

# Development only: creates the registry on the registry volume when none is there, before the
# migration Job and the Deployment. Its name carries the release, like the migration Job's.
resource "kubernetes_manifest" "registry_init" {
  count    = length(local.registry_init)
  manifest = local.registry_init[count.index]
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

  # init records the first head in the private store (DEF-008): after the dev PostgreSQL
  depends_on = [
    kubernetes_manifest.configmap,
    kubernetes_manifest.pvc,
    kubernetes_manifest.dev_postgres,
  ]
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
    kubernetes_manifest.sync_configmap,
    kubernetes_manifest.migrate_copy,
    kubernetes_manifest.dev_postgres,
    kubernetes_manifest.registry_init,
  ]
}

resource "kubernetes_manifest" "deployment" {
  manifest   = local.doc["deployment"]
  depends_on = [kubernetes_manifest.registry_init, kubernetes_manifest.migrate]
}

resource "kubernetes_manifest" "service" {
  manifest   = local.doc["service"]
  depends_on = [kubernetes_manifest.migrate]
}

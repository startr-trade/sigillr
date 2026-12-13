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
    name => replace(replace(replace(replace(replace(replace(replace(replace(replace(
      file("${local.dir}/${name}.yaml"),
      "IMAGE_TAG", var.image_tag),
      "namespace: sigillr\n", "namespace: ${var.namespace}\n"),
      "secretName: sigillr-tls\n", "secretName: ${var.tls_secret_name}\n"),
      "secretName: sigillr-login-tls\n", "secretName: ${var.login_tls_secret_name}\n"),
      "secretName: sigillr\n", "secretName: ${var.secret_name}\n"),
      "secretKeyRef: { name: sigillr,", "secretKeyRef: { name: ${var.secret_name},"),
      # MNT-004: the database CA ConfigMap the Deployment and the Jobs mount (optional).
      "name: sigillr-db-ca\n", "name: ${local.database_ca_configmap}\n"),
      # DEF-027: the Transit token's Secret and the engine's CA ConfigMap (both optional volumes).
      "secretName: sigillr-transit\n", "secretName: ${var.transit_secret_name}\n"),
    "name: sigillr-transit-ca\n", "name: ${local.transit_ca_configmap}\n")
  }

  # DEF-027: the Transit engine. With dev_transit, the development OpenBao in the namespace.
  transit_addr         = var.dev_transit ? "https://openbao.${var.namespace}.svc:8201" : var.transit_addr != "" ? var.transit_addr : var.openbao ? "https://openbao.${var.namespace}.svc:8200" : ""
  transit_ca_configmap = var.transit_ca_configmap == "" ? "sigillr-transit-ca" : var.transit_ca_configmap
  transit_rows = local.transit_addr == "" ? {} : merge({
    SIGILLR_TRANSIT_ADDR       = local.transit_addr
    SIGILLR_TRANSIT_TOKEN_FILE = "/run/secrets/sigillr-transit/token"
    }, var.transit_ca_configmap == "" ? {} : {
    SIGILLR_TRANSIT_CA_FILE = "/run/sigillr-transit-ca/ca.crt"
  })

  # DEF-027, development only: the in-memory OpenBao (empty unless dev_transit is on).
  dev_transit = [
    for d in(var.dev_transit ? split("\n---\n", replace(file("${local.dir}/dev/openbao.yaml"),
    "namespace: sigillr\n", "namespace: ${var.namespace}\n")) : []) : yamldecode(d)
  ]

  database_ca_configmap = var.database_ca_configmap == "" ? "sigillr-db-ca" : var.database_ca_configmap

  # MNT-004: TLS to both databases is one variable. verify-full sets both TLS rows and both CA
  # file rows (the CA ConfigMap is mounted at /run/sigillr-db-ca); off sets both TLS rows to off
  # and no CA row, since a CA file is refused while TLS is off.
  database_tls_rows = var.database_tls == "verify-full" ? {
    SIGILLR_INDEX_DATABASE_TLS       = "verify-full"
    SIGILLR_INDEX_DATABASE_CA_FILE   = "/run/sigillr-db-ca/ca.crt"
    SIGILLR_PRIVATE_DATABASE_TLS     = "verify-full"
    SIGILLR_PRIVATE_DATABASE_CA_FILE = "/run/sigillr-db-ca/ca.crt"
    } : {
    SIGILLR_INDEX_DATABASE_TLS   = "off"
    SIGILLR_PRIVATE_DATABASE_TLS = "off"
  }

  # DEF-062: the operator's name, and the names the module writes itself under any switch.
  operator_rows = var.operator_name == "" ? {} : { SIGILLR_OPERATOR_NAME = var.operator_name }
  module_rows_any_switch = [
    "SIGILLR_PUBLIC_ORIGIN", "SIGILLR_CERT_ORIGIN", "SIGILLR_OPERATOR_NAME",
    "SIGILLR_INDEX_DATABASE_TLS", "SIGILLR_INDEX_DATABASE_CA_FILE",
    "SIGILLR_PRIVATE_DATABASE_TLS", "SIGILLR_PRIVATE_DATABASE_CA_FILE",
    "SIGILLR_TRANSIT_ADDR", "SIGILLR_TRANSIT_TOKEN_FILE", "SIGILLR_TRANSIT_CA_FILE",
    "SIGILLR_AUDIT_BATCH_MAX_AGE",
    "SIGILLR_CSRF_KEY_FILE", "SIGILLR_SEAL_KEY_FILE", "SIGILLR_REGISTRY_SIGNING_KEY_FILE",
  ]
  module_settings = distinct(concat(
    keys(local.doc["configmap"].data),
    local.module_rows_any_switch,
    flatten([for c in local.doc["deployment"].spec.template.spec.containers : [for e in try(c.env, []) : e.name]]),
  ))
  extra_settings_taken = sort(setintersection(keys(var.extra_settings), local.module_settings))

  # FTR-016: text edits that move each generated key from Secret secret_name to Secret
  # generated_secret_name. Each applies only when its key is generated; each anchor is an exact
  # line of the manifest (the archtest generated_secret_wiring_anchors_exist fails when one is
  # missing or repeated, so a reformatted manifest cannot silently skip the wiring).
  generated_items = join("\n", [for k in local.generated_keys : "              - { key: ${k}, path: ${k} }"])
  deployment_1    = var.generate_secrets ? replace(local.raw["deployment"], "              - { key: SIGILLR_CSRF_KEY, path: SIGILLR_CSRF_KEY }\n", "") : local.raw["deployment"]
  deployment_2    = var.generate_seal_key ? replace(local.deployment_1, "              - { key: SIGILLR_SEAL_KEY, path: SIGILLR_SEAL_KEY }\n", "") : local.deployment_1
  deployment_3    = var.generate_registry_signing_key ? replace(local.deployment_2, "              - { key: registry-signing-key, path: registry-signing-key }\n", "") : local.deployment_2
  deployment_4 = !local.generate_any ? local.deployment_3 : replace(local.deployment_3,
    "        - name: audit\n          secret:\n",
  "        - name: generated\n          secret:\n            secretName: ${var.generated_secret_name}\n            items:\n${local.generated_items}\n        - name: audit\n          secret:\n")
  deployment = !local.generate_any ? local.deployment_4 : replace(local.deployment_4,
    "            - { name: audit, mountPath: /run/secrets/sigillr-audit, readOnly: true }\n",
  "            - { name: generated, mountPath: /run/secrets/sigillr-generated, readOnly: true }\n            - { name: audit, mountPath: /run/secrets/sigillr-audit, readOnly: true }\n")
  # The development registry-init Job (the only dev_files entry) reads the signing key from the
  # generated Secret, mounted where ConfigMap sigillr's SIGILLR_REGISTRY_SIGNING_KEY_FILE then
  # points (generated_file_rows), as in the Deployment.
  adapted = {
    for name, text in local.raw : name => (
      name == "deployment" ? local.deployment :
      !var.generate_registry_signing_key || !contains(local.dev_files, name) ? text :
      replace(replace(text,
        "        - name: signing-key\n          secret:\n            secretName: ${var.secret_name}\n",
        "        - name: signing-key\n          secret:\n            secretName: ${var.generated_secret_name}\n"),
        "            - { name: signing-key, mountPath: /run/secrets/sigillr, readOnly: true }\n",
      "            - { name: signing-key, mountPath: /run/secrets/sigillr-generated, readOnly: true }\n")
    )
  }
  # MNT-008: the sizing variables as exact anchor blocks of the manifests (the archtest
  # sizing_anchors_exist_once fails when one is missing or repeated). Defaults leave the text as is.
  sizing_anchor = "          resources:\n            requests:\n              cpu: 100m\n              memory: 128Mi\n            limits:\n              memory: 512Mi\n"
  sizing_block = { for name, r in { deployment = var.server_resources, "migrate-job" = var.migrate_resources } :
  name => "          resources:\n            requests:\n              cpu: ${r.requests.cpu}\n              memory: ${r.requests.memory}\n            limits:\n              memory: ${r.limits.memory}\n" }
  registry_volume_anchor = "      storage: 1Gi\n"
  sized = {
    for name, text in local.adapted : name => (
      contains(keys(local.sizing_block), name) ? replace(text, local.sizing_anchor, local.sizing_block[name]) :
      name == "pvc" ? replace(text, local.registry_volume_anchor, "      storage: ${var.registry_volume_size}\n") :
      text
    )
  }
  doc = { for name, text in local.sized : name => yamldecode(text) }

  # MNT-008: the registry claim with its storage class merged in, as migrate_copy does.
  registry_pvc = merge(local.doc["pvc"], {
    spec = merge(local.doc["pvc"].spec, var.registry_storage_class == "" ? {} : { storageClassName = var.registry_storage_class })
  })

  # FTR-023: the server's and the Jobs' pods go where var.node_selector says; empty leaves every
  # document as it is. Both branches go through yamlencode, because OpenTofu refuses a conditional
  # whose two object types differ.
  # The development registry-init Job is placed too, when dev_postgres makes it (local.dev_files).
  placed_docs = concat(["deployment", "migrate-job"], local.dev_files)
  placed = { for name, d in local.doc : name => yamldecode(
    length(var.node_selector) == 0 || !contains(local.placed_docs, name) ? yamlencode(d) :
    yamlencode(merge(d, { spec = merge(d.spec, { template = merge(d.spec.template, {
    spec = merge(d.spec.template.spec, { nodeSelector = var.node_selector }) }) }) }))
  ) }

  # Development only: empty unless dev_postgres is on.
  registry_init = [for n in local.dev_files : local.placed[n]]

  configmap = merge(local.doc["configmap"], {
    # DEF-027: the Transit rows on top.
    # FTR-026: and the batch age with the audit store.
    data = merge(merge(merge(merge(local.doc["configmap"].data, {
      SIGILLR_PUBLIC_ORIGIN = var.public_origin
      SIGILLR_CERT_ORIGIN   = var.login_origin
    }, local.database_tls_rows), local.transit_rows), local.audit_store_rows), local.operator_rows, var.extra_settings)
  })

  # FTR-016: the ConfigMap with the file paths of the generated keys pointed into the generated
  # Secret's mount (nothing is changed when no key is generated).
  configmap_generated = merge(local.configmap, {
    # MNT-008: with observability_lgtm, the OTLP endpoint of the namespace's otel-lgtm.
    data = merge(local.configmap.data, local.generated_file_rows, local.lgtm_rows)
  })

  # FTR-008: what the migration Job's `sigillr sync` reads. All public: the clone address, the
  # pinned origin, the in-cluster host to connect to, the pinned signers and the CA.
  sync_configmap = merge(local.doc["sync-configmap"], {
    data = merge(local.doc["sync-configmap"].data, {
      SIGILLR_SYNC_UPSTREAM   = "${var.public_origin}/registry.git"
      SIGILLR_SYNC_INSTANCE   = var.public_origin
      SIGILLR_SYNC_CONNECT_TO = "sigillr.${var.namespace}.svc.cluster.local:443"
      allowed_signers         = local.signers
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
  manifest   = local.configmap_generated
  depends_on = [kubernetes_manifest.namespace]

  # MNT-004: rules across variables (OpenTofu 1.8 validations see only their own variable).
  lifecycle {
    precondition {
      condition     = var.database_tls != "verify-full" || length(trimspace(var.database_ca_configmap)) > 0
      error_message = "database_ca_configmap must name the ConfigMap holding the database's CA certificate (key ca.crt) when database_tls is verify-full."
    }
    precondition {
      condition     = !(var.database_tls == "verify-full" && var.dev_postgres)
      error_message = "database_tls = \"verify-full\" cannot be used with dev_postgres: the development PostgreSQL has no TLS."
    }
    precondition {
      condition     = length(local.extra_settings_taken) == 0
      error_message = "extra_settings cannot set ${join(", ", local.extra_settings_taken)}: the module sets it (its own input, deploy/k8s/configmap.yaml or the Deployment's env)."
    }
  }
}

resource "kubernetes_manifest" "pvc" {
  manifest   = local.registry_pvc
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
    kubernetes_manifest.generated_secret,
  ]
}

# The Job's name carries the release; it must complete before the new version rolls out.
resource "kubernetes_manifest" "migrate" {
  manifest = local.placed["migrate-job"]
  # The Job controller adds its own labels and selector.
  computed_fields = ["metadata.labels", "metadata.annotations", "spec.selector", "spec.template.metadata.labels"]

  wait {
    condition {
      type   = "Complete"
      status = "True"
    }
  }

  timeouts {
    create = var.migrate_timeout
    update = var.migrate_timeout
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
  manifest   = local.placed["deployment"]
  depends_on = [kubernetes_manifest.registry_init, kubernetes_manifest.migrate, kubernetes_manifest.generated_secret, kubernetes_manifest.dev_transit, kubernetes_manifest.openbao, kubernetes_manifest.audit_store_init]
}

# DEF-027: without a Transit engine the instance runs, but two-factor does not. A failed check is
# a warning in OpenTofu: the plan still applies.
check "two_factor" {
  assert {
    condition     = local.transit_addr != ""
    error_message = "No Transit engine (transit_addr): two-factor, recovery codes and passkeys will answer 'not available'. See the guide's running page."
  }
}

resource "kubernetes_manifest" "service" {
  manifest   = local.doc["service"]
  depends_on = [kubernetes_manifest.migrate]
}

# FTR-026: the audit store in the namespace (versitygw with object lock on its own volume), with
# audit_store on. Each manifest of deploy/k8s/audit-store with the namespace, the release and the
# store's Secret name filled in; each anchor is exact (the archtest tofu_module_applies_audit_store
# fails when one is missing), so a reformatted manifest cannot silently skip the wiring.
locals {
  audit_store_files = var.audit_store ? ["pvc", "deployment", "service", "networkpolicy", "init-job"] : []
  audit_store_raw = {
    for name in local.audit_store_files :
    name => replace(replace(replace(replace(
      file("${local.dir}/audit-store/${name}.yaml"),
      "IMAGE_TAG", var.image_tag),
      "namespace: sigillr\n", "namespace: ${var.namespace}\n"),
      "name: sigillr-audit-store, key:", "name: ${var.audit_store_secret_name}, key:"),
    "secretName: sigillr-audit-store\n", "secretName: ${var.audit_store_secret_name}\n")
  }
  # The store container's resources block, replaced by audit_store_resources.
  audit_store_resources_anchor = "          resources:\n            requests:\n              cpu: 50m\n              memory: 64Mi\n            limits:\n              memory: 256Mi\n"
  audit_store_doc = {
    for name, text in local.audit_store_raw : name => yamldecode(name != "deployment" ? text :
      replace(text, local.audit_store_resources_anchor,
    "          resources:\n            requests:\n              cpu: ${var.audit_store_resources.requests.cpu}\n              memory: ${var.audit_store_resources.requests.memory}\n            limits:\n              memory: ${var.audit_store_resources.limits.memory}\n"))
  }
  # The store's Deployment and set-up Job go where var.node_selector places the server (FTR-023's
  # local.placed pattern), so on a cluster with several node pools the store runs beside the server.
  audit_store_placed_docs = ["deployment", "init-job"]
  audit_store_placed = { for name, d in local.audit_store_doc : name => yamldecode(
    length(var.node_selector) == 0 || !contains(local.audit_store_placed_docs, name) ? yamlencode(d) :
    yamlencode(merge(d, { spec = merge(d.spec, { template = merge(d.spec.template, {
    spec = merge(d.spec.template.spec, { nodeSelector = var.node_selector }) }) }) }))
  ) }
  audit_store_pvc = [for d in [lookup(local.audit_store_doc, "pvc", null)] : merge(d, {
    spec = merge(d.spec, {
      resources = { requests = { storage = var.audit_store_volume_size } }
    }, var.audit_store_storage_class == "" ? {} : { storageClassName = var.audit_store_storage_class })
  }) if d != null]
  # With the store, batches close after 60 s at the latest (the store's file count bounds its
  # volume: docs/guide/sizing.md).
  audit_store_rows = var.audit_store ? { SIGILLR_AUDIT_BATCH_MAX_AGE = "60s" } : {}
}

# Never deleted by an apply: turning audit_store off or destroying the environment fails the plan
# instead of deleting the audit events (docs/guide/running.md says how to remove it on purpose).
resource "kubernetes_manifest" "audit_store_pvc" {
  count      = var.audit_store ? 1 : 0
  manifest   = local.audit_store_pvc[0]
  depends_on = [kubernetes_manifest.namespace]

  lifecycle {
    prevent_destroy = true
  }
}

resource "kubernetes_manifest" "audit_store_deployment" {
  count      = var.audit_store ? 1 : 0
  manifest   = local.audit_store_placed["deployment"]
  depends_on = [kubernetes_manifest.audit_store_pvc]

  wait {
    rollout = true
  }
}

resource "kubernetes_manifest" "audit_store_service" {
  count      = var.audit_store ? 1 : 0
  manifest   = local.audit_store_doc["service"]
  depends_on = [kubernetes_manifest.namespace]
}

resource "kubernetes_manifest" "audit_store_networkpolicy" {
  count      = var.audit_store ? 1 : 0
  manifest   = local.audit_store_doc["networkpolicy"]
  depends_on = [kubernetes_manifest.namespace]
}

# The store's users and the object-locked bucket, at every release, before the server starts.
resource "kubernetes_manifest" "audit_store_init" {
  count    = var.audit_store ? 1 : 0
  manifest = local.audit_store_placed["init-job"]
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
    kubernetes_manifest.audit_store_pvc,
    kubernetes_manifest.audit_store_deployment,
    kubernetes_manifest.audit_store_service,
    kubernetes_manifest.audit_store_networkpolicy,
  ]
}

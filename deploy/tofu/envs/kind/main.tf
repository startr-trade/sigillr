# The local kind environment (FEAT-023): the module with the dev PostgreSQL, a local CA, server
# certificates for both host names and a client certificate, and a NodePort reachable on 127.0.0.1:8443 (deploy/kind/kind.yaml).
# Local only (B-070); state is local and git-ignored.
#
#   tofu -chdir=deploy/tofu/envs/kind init
#   tofu -chdir=deploy/tofu/envs/kind apply -auto-approve -var image_tag=dev
#
# FTR-016: `make kind-test KIND_MODULE_SECRETS=true` lets the module make the form-token key, the
# sealing key and the registry signing key itself (variable module_secrets) under encrypted state.

terraform {
  required_version = ">= 1.8"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "3.5.0"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "4.4.2"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.7.2"
    }
  }
}

variable "image_tag" {
  description = "Image tag loaded into kind (make image tags dev)."
  type        = string
}

variable "module_secrets" {
  description = "FTR-016: let the module generate the form-token key, the sealing key and the registry signing key (Secret sigillr-generated) instead of this environment. The module requires encrypted state for the last two: set TF_ENCRYPTION from local-state-encryption.hcl (make kind-test KIND_MODULE_SECRETS=true does). The default (false) leaves this environment as it was."
  type        = bool
  default     = false
}

variable "audit_store" {
  description = "FTR-026: run the audit store (versitygw with object lock) in the namespace, with generated credentials in Secrets sigillr-audit and sigillr-audit-store, so the server's audit sink writes to it. Default on."
  type        = bool
  default     = true
}

variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/config"
}

provider "kubernetes" {
  config_path    = pathexpand(var.kubeconfig_path)
  config_context = "kind-sigillr"
}

locals {
  public_host = "sigillr.localhost"
  login_host  = "login.sigillr.localhost"
  # kind only: the dev PostgreSQL's sample password, never a real one.
  database_url = "postgres://sigillr:sample-db-password-not-real@postgres.${module.sigillr.namespace}.svc:5432/sigillr"
}

module "sigillr" {
  source        = "../../modules/sigillr"
  image_tag     = var.image_tag
  dev_postgres  = true
  public_origin = "https://${local.public_host}:8443"
  login_origin  = "https://${local.login_host}:8443"
  # FTR-008: the migration Job's sync pins the registry key and trusts the local CA.
  # With module_secrets the module pins the key it generated.
  registry_allowed_signers = var.module_secrets ? "" : "sigillr namespaces=\"git,sigillr-op\" ${trimspace(tls_private_key.registry_signing[0].public_key_openssh)}"
  sync_ca_pem              = tls_self_signed_cert.ca.cert_pem

  # FTR-016: the module's own secrets. The state is local, git-ignored and encrypted (TF_ENCRYPTION,
  # see var.module_secrets), which is what state_encryption_configured asserts.
  generate_secrets              = var.module_secrets
  generate_seal_key             = var.module_secrets
  generate_registry_signing_key = var.module_secrets
  state_encryption_configured   = var.module_secrets

  # DEF-027: the development OpenBao as the Transit engine, its CA from this environment.
  dev_transit          = true
  transit_ca_configmap = "sigillr-transit-ca"

  # FTR-026: the audit store in the namespace, with the Secrets below.
  audit_store = var.audit_store
}

# A local CA, the server certificate and a client certificate (for the walkthrough and kind-smoke.sh).
resource "tls_private_key" "ca" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem       = tls_private_key.ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = 24 * 30
  allowed_uses          = ["cert_signing", "crl_signing"]
  subject {
    common_name = "sigillr kind local CA"
  }
}

resource "tls_private_key" "public" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "public" {
  private_key_pem = tls_private_key.public.private_key_pem
  dns_names       = [local.public_host]
  subject {
    common_name = local.public_host
  }
}

resource "tls_locally_signed_cert" "public" {
  cert_request_pem      = tls_cert_request.public.cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 24 * 30
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

resource "tls_private_key" "login" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "login" {
  private_key_pem = tls_private_key.login.private_key_pem
  dns_names       = [local.login_host]
  subject {
    common_name = local.login_host
  }
}

resource "tls_locally_signed_cert" "login" {
  cert_request_pem      = tls_cert_request.login.cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 24 * 30
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

resource "tls_private_key" "client" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "client" {
  private_key_pem = tls_private_key.client.private_key_pem
  subject {
    common_name = "sigillr kind client"
  }
}

resource "tls_locally_signed_cert" "client" {
  cert_request_pem      = tls_cert_request.client.cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 24 * 30
  allowed_uses          = ["digital_signature", "client_auth"]
}

resource "tls_private_key" "registry_signing" {
  count     = var.module_secrets ? 0 : 1
  algorithm = "ED25519"
}

resource "kubernetes_manifest" "secret_tls" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr-tls", namespace = module.sigillr.namespace }
    data = {
      "tls.crt"       = base64encode(tls_locally_signed_cert.public.cert_pem)
      "tls.key"       = base64encode(tls_private_key.public.private_key_pem)
      "client-ca.crt" = base64encode(tls_self_signed_cert.ca.cert_pem)
    }
  }
}

resource "kubernetes_manifest" "secret_login_tls" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr-login-tls", namespace = module.sigillr.namespace }
    data = {
      "tls.crt" = base64encode(tls_locally_signed_cert.login.cert_pem)
      "tls.key" = base64encode(tls_private_key.login.private_key_pem)
    }
  }
}

# kind only: the form token key and the local sealer's key, 32 random bytes each, generated per
# cluster and kept only in the local state. `.base64` is standard base64 with padding, which both
# settings' parsers take.
resource "random_bytes" "csrf_key" {
  count  = var.module_secrets ? 0 : 1
  length = 32
}

resource "random_bytes" "seal_key" {
  count  = var.module_secrets ? 0 : 1
  length = 32
}

resource "kubernetes_manifest" "secret" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr", namespace = module.sigillr.namespace }
    data = merge({
      SIGILLR_INDEX_DATABASE_URL   = base64encode(local.database_url)
      SIGILLR_PRIVATE_DATABASE_URL = base64encode(local.database_url)
      "client.crt"                 = base64encode(tls_locally_signed_cert.client.cert_pem)
      "client.key"                 = base64encode(tls_private_key.client.private_key_pem)
      }, var.module_secrets ? {} : {
      SIGILLR_CSRF_KEY       = base64encode(random_bytes.csrf_key[0].base64)
      SIGILLR_SEAL_KEY       = base64encode(random_bytes.seal_key[0].base64)
      "registry-signing-key" = base64encode(tls_private_key.registry_signing[0].private_key_openssh)
    })
  }
}

# kind only: the NodePort that deploy/kind/kind.yaml maps to 127.0.0.1:8443.
resource "kubernetes_manifest" "nodeport" {
  manifest = {
    apiVersion = "v1"
    kind       = "Service"
    metadata   = { name = "sigillr-nodeport", namespace = module.sigillr.namespace }
    spec = {
      type     = "NodePort"
      selector = { "app.kubernetes.io/name" = "sigillr", "app.kubernetes.io/component" = "server" }
      ports    = [{ name = "https", port = 8443, targetPort = 8443, nodePort = 30443, protocol = "TCP" }]
    }
  }
}

# DEF-027, kind only: the development OpenBao's server certificate from the local CA, its root
# token, and what Sigillr reads: the token (Secret sigillr-transit) and the CA (ConfigMap
# sigillr-transit-ca).
resource "tls_private_key" "openbao" {
  algorithm   = "ECDSA"
  ecdsa_curve = "P256"
}

resource "tls_cert_request" "openbao" {
  private_key_pem = tls_private_key.openbao.private_key_pem
  dns_names       = ["openbao.${module.sigillr.namespace}.svc"]
  subject {
    common_name = "openbao.${module.sigillr.namespace}.svc"
  }
}

resource "tls_locally_signed_cert" "openbao" {
  cert_request_pem      = tls_cert_request.openbao.cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = 24 * 30
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
}

resource "random_password" "openbao_token" {
  length  = 32
  special = false
}

resource "kubernetes_manifest" "secret_openbao" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "openbao", namespace = module.sigillr.namespace }
    data = {
      token     = base64encode(random_password.openbao_token.result)
      "tls.crt" = base64encode(tls_locally_signed_cert.openbao.cert_pem)
      "tls.key" = base64encode(tls_private_key.openbao.private_key_pem)
    }
  }
}

resource "kubernetes_manifest" "secret_transit" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr-transit", namespace = module.sigillr.namespace }
    data       = { token = base64encode(random_password.openbao_token.result) }
  }
}

resource "kubernetes_manifest" "transit_ca" {
  manifest = {
    apiVersion = "v1"
    kind       = "ConfigMap"
    metadata   = { name = "sigillr-transit-ca", namespace = module.sigillr.namespace }
    data       = { "ca.crt" = tls_self_signed_cert.ca.cert_pem }
  }
}

# FTR-026, kind only: the audit store's root, writer and audit-role secrets, generated per cluster
# and kept only in the local, encrypted state; the writer's credential and the store's endpoint in
# Secret sigillr-audit (the server's audit sink), the root and the audit role in Secret
# sigillr-audit-store (the store and its set-up Job). A pod that starts before its Secret exists
# waits in CreateContainerConfigError until it does.
resource "random_password" "audit_store" {
  for_each = var.audit_store ? toset(["root", "writer", "auditor"]) : toset([])
  length   = 32
  special  = false
}

resource "kubernetes_manifest" "secret_audit" {
  count = var.audit_store ? 1 : 0
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr-audit", namespace = module.sigillr.namespace }
    data = {
      SIGILLR_AUDIT_S3_ENDPOINT               = base64encode(module.sigillr.audit_store_endpoint)
      SIGILLR_AUDIT_S3_BUCKET                 = base64encode("sigillr-audit")
      SIGILLR_AUDIT_S3_REGION                 = base64encode("us-east-1")
      SIGILLR_AUDIT_S3_ACCESS_KEY_ID          = base64encode("sigillr-writer")
      SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY_FILE = base64encode("/run/secrets/sigillr-audit/secret-access-key")
      "secret-access-key"                     = base64encode(random_password.audit_store["writer"].result)
    }
  }
}

resource "kubernetes_manifest" "secret_audit_store" {
  count = var.audit_store ? 1 : 0
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr-audit-store", namespace = module.sigillr.namespace }
    data = {
      "root-access-key-id"        = base64encode("sigillr-root")
      "root-secret-access-key"    = base64encode(random_password.audit_store["root"].result)
      "auditor-access-key-id"     = base64encode("sigillr-auditor")
      "auditor-secret-access-key" = base64encode(random_password.audit_store["auditor"].result)
    }
  }
}

output "namespace" {
  value = module.sigillr.namespace
}

output "dns_names" {
  value = module.sigillr.dns_names
}

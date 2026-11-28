# The local kind environment (FEAT-023): the module with the dev PostgreSQL, a local CA, server
# certificates for both host names and a client certificate, and a NodePort reachable on 127.0.0.1:8443 (deploy/kind/kind.yaml).
# Local only (B-070); state is local and git-ignored.
#
#   tofu -chdir=deploy/tofu/envs/kind init
#   tofu -chdir=deploy/tofu/envs/kind apply -auto-approve -var image_tag=dev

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
  registry_allowed_signers = "sigillr namespaces=\"git,sigillr-op\" ${trimspace(tls_private_key.registry_signing.public_key_openssh)}"
  sync_ca_pem              = tls_self_signed_cert.ca.cert_pem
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
  length = 32
}

resource "random_bytes" "seal_key" {
  length = 32
}

resource "kubernetes_manifest" "secret" {
  manifest = {
    apiVersion = "v1"
    kind       = "Secret"
    type       = "Opaque"
    metadata   = { name = "sigillr", namespace = module.sigillr.namespace }
    data = {
      SIGILLR_INDEX_DATABASE_URL   = base64encode(local.database_url)
      SIGILLR_PRIVATE_DATABASE_URL = base64encode(local.database_url)
      SIGILLR_CSRF_KEY             = base64encode(random_bytes.csrf_key.base64)
      SIGILLR_SEAL_KEY             = base64encode(random_bytes.seal_key.base64)
      "registry-signing-key"       = base64encode(tls_private_key.registry_signing.private_key_openssh)
      "client.crt"                 = base64encode(tls_locally_signed_cert.client.cert_pem)
      "client.key"                 = base64encode(tls_private_key.client.private_key_pem)
    }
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

output "namespace" {
  value = module.sigillr.namespace
}

output "dns_names" {
  value = module.sigillr.dns_names
}

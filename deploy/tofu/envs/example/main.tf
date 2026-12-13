# A production-shaped environment for one sigillr instance (FEAT-023). Copy this directory, set the
# variables (terraform.tfvars.example), and add your state backend. It creates nothing outside the
# cluster: DNS, certificates, the database and the audit bucket are yours (README.md).

terraform {
  required_version = ">= 1.8"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "3.5.0"
    }
  }
  # State backend: yours to choose (README.md).

  # FTR-016: state encryption. The module can generate the sealing key and the registry signing key
  # (generate_seal_key, generate_registry_signing_key); a generated value is written to the state,
  # so the state must be encrypted first. To turn it on, uncomment this block and the variable
  # below it, export TF_VAR_state_passphrase (at least 16 characters, kept out of the repository),
  # and set state_encryption_configured = true in terraform.tfvars. `enforced = true` makes
  # OpenTofu refuse a plain state or plan. A KMS key provider (key_provider "aws_kms", "gcp_kms"
  # and others) is the stronger choice: the passphrase is the key's only protection.
  #
  # encryption {
  #   key_provider "pbkdf2" "state" {
  #     passphrase = var.state_passphrase
  #   }
  #   method "aes_gcm" "state" {
  #     keys = key_provider.pbkdf2.state
  #   }
  #   state {
  #     method   = method.aes_gcm.state
  #     enforced = true
  #   }
  #   plan {
  #     method   = method.aes_gcm.state
  #     enforced = true
  #   }
  # }
}

# variable "state_passphrase" {
#   description = "Passphrase of the state encryption (read from TF_VAR_state_passphrase)."
#   type        = string
#   sensitive   = true
#   validation {
#     condition     = length(var.state_passphrase) >= 16
#     error_message = "state_passphrase must be at least 16 characters."
#   }
# }

provider "kubernetes" {
  config_path    = pathexpand(var.kubeconfig_path)
  config_context = var.kube_context == "" ? null : var.kube_context
}

module "sigillr" {
  # A copy outside this repository points at a release instead, for example
  # git::https://github.com/startr-trade/sigillr.git//deploy/tofu/modules/sigillr?ref=v0.2.0
  source = "../../modules/sigillr"

  image_tag             = var.image_tag
  namespace             = var.namespace
  dev_postgres          = false
  public_origin         = var.public_origin
  login_origin          = var.login_origin
  secret_name           = var.database_url_secret
  tls_secret_name       = var.tls_secret_name
  login_tls_secret_name = var.login_tls_secret_name

  # MNT-004: verified TLS to the operator's PostgreSQL; its CA certificate in this ConfigMap.
  database_tls          = var.database_tls
  database_ca_configmap = var.database_ca_configmap

  # FTR-008: what the migration Job's sync pins, and its own claim.
  registry_allowed_signers   = var.registry_allowed_signers
  sync_ca_pem                = var.sync_ca_pem
  migrate_copy_size          = var.migrate_copy_size
  migrate_copy_storage_class = var.migrate_copy_storage_class

  # FTR-016: secrets the module can make (all off by default). The sealing key and the registry
  # signing key are made only with state_encryption_configured = true, which asserts the
  # encryption block above is on.
  generate_secrets              = var.generate_secrets
  generate_seal_key             = var.generate_seal_key
  generate_registry_signing_key = var.generate_registry_signing_key
  state_encryption_configured   = var.state_encryption_configured
  generated_secret_name         = var.generated_secret_name
  node_selector                 = var.node_selector

  # DEF-027: the Transit engine for two-factor, recovery codes and passkeys (README).
  transit_addr         = var.transit_addr
  transit_secret_name  = var.transit_secret_name
  transit_ca_configmap = var.transit_ca_configmap

  # DEF-062: the operator's name and further plain settings (the guide's configuration page).
  operator_name  = var.operator_name
  extra_settings = var.extra_settings

  # MNT-008: sizing (the guide's sizing page; terraform.tfvars.example has the measured values).
  server_resources       = var.server_resources
  migrate_resources      = var.migrate_resources
  registry_volume_size   = var.registry_volume_size
  registry_storage_class = var.registry_storage_class

  # FTR-026: the audit store in the namespace (README; Secret sigillr-audit-store first).
  audit_store               = var.audit_store
  audit_store_storage_class = var.audit_store_storage_class
}

output "audit_store_endpoint" {
  description = "With audit_store: SIGILLR_AUDIT_S3_ENDPOINT for Secret sigillr-audit; null when off."
  value       = module.sigillr.audit_store_endpoint
}

output "two_factor_available" {
  description = "Whether a Transit engine is configured; without one two-factor answers 'not available'."
  value       = module.sigillr.two_factor_available
}

output "namespace" {
  value = module.sigillr.namespace
}

output "service_name" {
  value = module.sigillr.service_name
}

output "dns_names" {
  description = "Point both names at your load balancer or TLS-passthrough ingress, and issue a certificate for each."
  value       = module.sigillr.dns_names
}

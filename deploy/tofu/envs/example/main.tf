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
}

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

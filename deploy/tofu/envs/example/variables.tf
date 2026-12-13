variable "image_tag" {
  description = "The sigillr release to deploy, for example 0.2.0 (no latest, B-072)."
  type        = string
}

variable "public_origin" {
  description = "Your instance's public origin, for example https://sigillr.example.org."
  type        = string
}

variable "login_origin" {
  description = "Your instance's login origin, for example https://login.sigillr.example.org."
  type        = string
}

variable "database_url_secret" {
  description = "Name of the Secret you created with the settings' secrets: SIGILLR_INDEX_DATABASE_URL, SIGILLR_PRIVATE_DATABASE_URL, SIGILLR_CSRF_KEY and registry-signing-key (shape: deploy/k8s/secrets.example.yaml)."
  type        = string
}

variable "tls_secret_name" {
  description = "Secret with tls.crt and tls.key for the public host name."
  type        = string
}

variable "login_tls_secret_name" {
  description = "Secret with tls.crt and tls.key for the login host name."
  type        = string
}

variable "kubeconfig_path" {
  description = "Kubeconfig of the cluster to deploy to."
  type        = string
}

variable "kube_context" {
  description = "Kubeconfig context; empty means the current one."
  type        = string
  default     = ""
}

variable "namespace" {
  description = "Namespace to run in."
  type        = string
  default     = "sigillr"
}

variable "registry_allowed_signers" {
  description = "The registry signing key's public line, as allowed_signers: sigillr namespaces=\"git,sigillr-op\" ssh-ed25519 AAAA... (taken out of band; the migration Job verifies its copy against it). Keep a rotated key's old line while its commits are in the copy. May be empty only with generate_registry_signing_key (the generated key's line is pinned; lines given here are added after it)."
  type        = string
  default     = ""
}

variable "sync_ca_pem" {
  description = "PEM certificates the migration Job trusts for your instance's certificate when it is from a private CA; empty means the system roots."
  type        = string
  default     = ""
}

variable "migrate_copy_size" {
  description = "Size of the migration Job's own claim for its verified copy (the copy plus one sync's quarantine)."
  type        = string
  default     = "2Gi"
}

variable "migrate_copy_storage_class" {
  description = "Storage class of the migration Job's claim; empty means the cluster default."
  type        = string
  default     = ""
}

variable "database_tls" {
  description = "TLS to PostgreSQL: \"verify-full\" for a managed or remote database (this example), or \"off\" for one on a network you alone control."
  type        = string
  default     = "verify-full"
}

variable "database_ca_configmap" {
  description = "The ConfigMap holding the database's CA certificate (key ca.crt), created beforehand; see the README's prerequisites."
  type        = string
  default     = "sigillr-db-ca"
}

variable "generate_secrets" {
  description = "Let the module make the form-token key (SIGILLR_CSRF_KEY). The value is then in the state."
  type        = bool
  default     = false
}

variable "generate_seal_key" {
  description = "Let the module make the sealing key (SIGILLR_SEAL_KEY). Needs state_encryption_configured. The value is then in the state; a sealing key cannot be rotated in this release."
  type        = bool
  default     = false
}

variable "generate_registry_signing_key" {
  description = "Let the module make the registry signing key (Ed25519). Needs state_encryption_configured. The private key is then in the state."
  type        = bool
  default     = false
}

variable "state_encryption_configured" {
  description = "Your statement that main.tf's encryption block is uncommented, with enforced = true for state and plan. Set it true only with that block on."
  type        = bool
  default     = false
}

variable "generated_secret_name" {
  description = "The Secret the module makes for the keys it generates."
  type        = string
  default     = "sigillr-generated"
}

variable "node_selector" {
  description = "Labels a node must carry for Sigillr's pods (a Kubernetes nodeSelector); empty means any node. Example: { \"kubernetes.io/arch\" = \"arm64\" }."
  type        = map(string)
  default     = {}
}

variable "transit_addr" {
  description = "The Transit engine's https address (OpenBao or Vault), for two-factor, recovery codes and passkeys; empty means none (a plan-time warning says so)."
  type        = string
  default     = ""
}

variable "transit_secret_name" {
  description = "The Secret holding the Transit token (key token), created beforehand and kept fresh."
  type        = string
  default     = "sigillr-transit"
}

variable "transit_ca_configmap" {
  description = "The ConfigMap holding the Transit engine's CA certificate (key ca.crt); empty when it chains to a public CA."
  type        = string
  default     = ""
}

variable "operator_name" {
  description = "The operator's name (the module's operator_name, SIGILLR_OPERATOR_NAME); empty writes no row."
  type        = string
  default     = ""
}

variable "extra_settings" {
  description = "Further plain settings for the server (the module's extra_settings); secrets are refused."
  type        = map(string)
  default     = {}
}

# MNT-008: sizing, passed to the module (defaults: the shipped manifests' values).
variable "server_resources" {
  description = "The server container's requests and memory limit (the guide's sizing page)."
  type = object({
    requests = object({ cpu = string, memory = string })
    limits   = object({ memory = string })
  })
  default = {
    requests = { cpu = "100m", memory = "128Mi" }
    limits   = { memory = "512Mi" }
  }
}

variable "migrate_resources" {
  description = "The migration Job's requests and memory limit."
  type = object({
    requests = object({ cpu = string, memory = string })
    limits   = object({ memory = string })
  })
  default = {
    requests = { cpu = "100m", memory = "128Mi" }
    limits   = { memory = "512Mi" }
  }
}

variable "registry_volume_size" {
  description = "Size of the registry volume."
  type        = string
  default     = "1Gi"
}

variable "registry_storage_class" {
  description = "Storage class of the registry volume; empty means the cluster default."
  type        = string
  default     = ""
}

variable "audit_store" {
  description = "Run the audit store (versitygw with object lock) in the namespace instead of an outside bucket; needs Secret sigillr-audit-store (README)."
  type        = bool
  default     = false
}

variable "audit_store_storage_class" {
  description = "With audit_store: the storage class of the store's volume (for example oci-bv); empty means the cluster's default."
  type        = string
  default     = ""
}

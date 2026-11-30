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
  description = "The registry signing key's public line, as allowed_signers: sigillr namespaces=\"git,sigillr-op\" ssh-ed25519 AAAA... (taken out of band; the migration Job verifies its copy against it). Keep a rotated key's old line while its commits are in the copy."
  type        = string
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

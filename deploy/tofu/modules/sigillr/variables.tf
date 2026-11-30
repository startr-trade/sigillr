variable "image_tag" {
  description = "The sigillr release to deploy (for example 0.2.0). No default and no latest: a deployment names its release (B-072)."
  type        = string
  validation {
    condition     = length(var.image_tag) > 0 && var.image_tag != "latest" && var.image_tag != "IMAGE_TAG"
    error_message = "image_tag must name a release; latest and the IMAGE_TAG sentinel are refused."
  }
}

variable "namespace" {
  description = "Namespace sigillr runs in."
  type        = string
  default     = "sigillr"
}

variable "manifest_dir" {
  description = "Directory of the plain manifests, absolute or relative to the root module. Empty means the deploy/k8s directory beside this module (the module's own release)."
  type        = string
  default     = ""
}

variable "dev_postgres" {
  description = "Development only (kind, never a real instance): also run the single-pod PostgreSQL of deploy/k8s/dev and the registry-init Job that creates the registry when none is there."
  type        = bool
  default     = false
}

variable "database_tls" {
  description = "TLS to both PostgreSQL databases (MNT-004): \"off\" (default; a database on the same node or a network you alone control) or \"verify-full\" (the server's certificate is verified against database_ca_configmap; required for a managed or remote database). verify-full is refused with dev_postgres."
  type        = string
  default     = "off"
  validation {
    condition     = contains(["off", "verify-full"], var.database_tls)
    error_message = "database_tls must be \"off\" or \"verify-full\"."
  }
}

variable "database_ca_configmap" {
  description = "With database_tls = \"verify-full\": the ConfigMap in the namespace holding the database's CA certificate under key ca.crt (shape: deploy/k8s/secrets.example.yaml), mounted at /run/sigillr-db-ca. Required then; unused with off."
  type        = string
  default     = ""
}

variable "database_pod_labels" {
  description = "Labels of the operator's own PostgreSQL pods, when they run in this namespace: the NetworkPolicy deploy/k8s/networkpolicy.yaml then admits only Sigillr's pods to them. Empty: with dev_postgres the development PostgreSQL's label, otherwise no policy (a database outside the namespace is restricted by the operator's own means)."
  type        = map(string)
  default     = {}
}

variable "public_origin" {
  description = "The instance's public origin, https://host[:port] (SIGILLR_PUBLIC_ORIGIN, the OIDC issuer). No default: an operator always says which instance it runs."
  type        = string
  validation {
    condition     = can(regex("^https://[a-z0-9.-]+(:[0-9]+)?$", var.public_origin))
    error_message = "public_origin must be https://host[:port] with no path."
  }
}

variable "login_origin" {
  description = "The instance's login origin, https://host[:port] (SIGILLR_CERT_ORIGIN), where a client certificate is requested. No default."
  type        = string
  validation {
    condition     = can(regex("^https://[a-z0-9.-]+(:[0-9]+)?$", var.login_origin))
    error_message = "login_origin must be https://host[:port] with no path."
  }
}

variable "secret_name" {
  description = "Existing Secret holding SIGILLR_INDEX_DATABASE_URL, SIGILLR_PRIVATE_DATABASE_URL, SIGILLR_CSRF_KEY and registry-signing-key (shape: deploy/k8s/secrets.example.yaml)."
  type        = string
  default     = "sigillr"
}

variable "tls_secret_name" {
  description = "Secret holding tls.crt and tls.key for the public host name."
  type        = string
  default     = "sigillr-tls"
}

variable "login_tls_secret_name" {
  description = "Secret holding tls.crt and tls.key for the login host name."
  type        = string
  default     = "sigillr-login-tls"
}

variable "registry_allowed_signers" {
  description = "The pinned registry signers the migration Job's sync verifies against (FTR-008): OpenSSH allowed_signers lines for the registry signing key, taken out of band. Public; never a Secret."
  type        = string
  validation {
    condition     = length(trimspace(var.registry_allowed_signers)) > 0 && startswith(var.registry_allowed_signers, "sigillr namespaces=\"git,sigillr-op\" ")
    error_message = "registry_allowed_signers must be allowed_signers lines starting `sigillr namespaces=\"git,sigillr-op\" `."
  }
}

variable "sync_ca_pem" {
  description = "PEM certificates replacing the system roots for the migration Job's sync (a private CA, as on kind). Empty means the system roots."
  type        = string
  default     = ""
}

variable "migrate_copy_size" {
  description = "Size of the migration Job's own claim sigillr-migrate-copy (FTR-008): the copy plus one sync's quarantine. A placeholder until the sync_clone_throughput bench measures disk use per identity."
  type        = string
  default     = "2Gi"
  validation {
    condition     = can(regex("^[0-9]+(Mi|Gi)$", var.migrate_copy_size))
    error_message = "migrate_copy_size must be a size such as 2Gi or 512Mi."
  }
}

variable "migrate_copy_storage_class" {
  description = "Storage class of sigillr-migrate-copy; empty means the cluster default."
  type        = string
  default     = ""
}

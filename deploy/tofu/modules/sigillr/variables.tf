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

variable "operator_name" {
  description = "DEF-062: the operator's name (SIGILLR_OPERATOR_NAME, docs/guide/configuration.md): 1 to 100 characters, no control character, no leading or trailing space. Empty (default): the row is not written. From the release that carries MNT-017 on, the name is reserved for sign-up only when it is set."
  type        = string
  default     = ""
  validation {
    condition     = var.operator_name == "" || (trimspace(var.operator_name) == var.operator_name && length(var.operator_name) <= 100 && !can(regex("\\p{Cc}", var.operator_name)))
    error_message = "operator_name must be 1 to 100 characters with no control character and no leading or trailing space, or empty."
  }
}

variable "extra_settings" {
  description = "DEF-062: further plain (non-secret) settings for the server, written as rows of ConfigMap sigillr, for example { SIGILLR_OPERATOR_URL = \"https://example.org\" }. Names are SIGILLR_ settings (docs/guide/configuration.md). Refused: a secret (it belongs in Secret secret_name) and a name the module sets itself (its own inputs, deploy/k8s/configmap.yaml, the Deployment's env); a name the server does not know stops it at start."
  type        = map(string)
  default     = {}
  validation {
    condition     = alltrue([for k in keys(var.extra_settings) : can(regex("^SIGILLR_[A-Z0-9_]+$", k))])
    error_message = "extra_settings names must be SIGILLR_ followed by capitals, digits and _."
  }
  validation {
    condition     = length(setintersection(keys(var.extra_settings), ["SIGILLR_INDEX_DATABASE_URL", "SIGILLR_PRIVATE_DATABASE_URL", "SIGILLR_CSRF_KEY", "SIGILLR_DCR_INITIAL_TOKEN_HASHES", "SIGILLR_SEAL_KEY", "SIGILLR_AUDIT_S3_SECRET_ACCESS_KEY"])) == 0
    error_message = "extra_settings cannot hold a secret setting: put it in Secret secret_name (shape: deploy/k8s/secrets.example.yaml)."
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
  description = "The pinned registry signers the migration Job's sync verifies against (FTR-008): OpenSSH allowed_signers lines for the registry signing key, taken out of band. Public; never a Secret. Empty only when generate_registry_signing_key is on (the generated key's line is pinned); then lines given here are added after it (for example a rotated key's old line)."
  type        = string
  default     = ""
  validation {
    condition     = trimspace(var.registry_allowed_signers) == "" || startswith(var.registry_allowed_signers, "sigillr namespaces=\"git,sigillr-op\" ")
    error_message = "registry_allowed_signers must be empty or allowed_signers lines starting `sigillr namespaces=\"git,sigillr-op\" `."
  }
}

variable "generate_secrets" {
  description = "Make the form-token key (SIGILLR_CSRF_KEY) in the module, into Secret generated_secret_name. Off by default: the operator creates it in Secret secret_name. The value is then in the OpenTofu state."
  type        = bool
  default     = false
}

variable "generate_seal_key" {
  description = "Make the sealing key (SIGILLR_SEAL_KEY) in the module. Off by default. Needs state_encryption_configured: the value is written to the state, and whoever reads the state could unseal every stored OIDC signing key and TOTP secret."
  type        = bool
  default     = false
}

variable "generate_registry_signing_key" {
  description = "Make the registry signing key (an Ed25519 key) in the module. Off by default. Needs state_encryption_configured: the private half is written to the state, and whoever reads the state could sign registry commits that verifiers accept."
  type        = bool
  default     = false
}

variable "state_encryption_configured" {
  description = "The operator's statement that the root module configures OpenTofu state encryption with enforced = true for state and plan (envs/example shows the block). A module cannot read the root's encryption block, so this is an assertion; generate_seal_key and generate_registry_signing_key are refused without it."
  type        = bool
  default     = false
}

variable "generated_secret_name" {
  description = "Secret the module makes to hold the keys it generates (only those); the Deployment reads them from it. Unused when nothing is generated."
  type        = string
  default     = "sigillr-generated"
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

# MNT-008: sizing. The defaults are the shipped manifests' values (deployment.yaml,
# migrate-job.yaml, pvc.yaml), so an apply without them changes nothing; the guide's sizing page
# gives the values measured on an arm64 node. No CPU limit: a CPU limit throttles lookups.
variable "server_resources" {
  description = "MNT-008: the server container's CPU and memory requests and its memory limit (no CPU limit)."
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
  description = "MNT-008: the migration Job's CPU and memory requests and its memory limit (no CPU limit)."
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
  description = "MNT-008: size of the registry volume sigillr-registry (50Gi is the smallest OCI block volume)."
  type        = string
  default     = "1Gi"
  validation {
    condition     = can(regex("^[0-9]+(Mi|Gi|Ti)$", var.registry_volume_size))
    error_message = "registry_volume_size must be a size such as 50Gi."
  }
}

variable "registry_storage_class" {
  description = "MNT-008: storage class of sigillr-registry; empty means the cluster default."
  type        = string
  default     = ""
}

variable "observability_lgtm" {
  description = "MNT-008: also run Grafana's otel-lgtm (deploy/k8s/observability) in the namespace and send Sigillr's metrics to it (OTEL_EXPORTER_OTLP_ENDPOINT). About 200m CPU and 512Mi-1Gi of memory, and a 50Gi claim of the default class."
  type        = bool
  default     = false
}

variable "node_selector" {
  description = "Labels a node must carry for Sigillr's pods: the server, the migration Job, with dev_postgres the registry-init Job, and with openbao OpenBao's StatefulSet (a Kubernetes nodeSelector). Empty means any node: the image runs on linux/amd64 and linux/arm64. Example: { \"kubernetes.io/arch\" = \"arm64\" }."
  type        = map(string)
  default     = {}
}

variable "transit_addr" {
  description = "DEF-027: the Transit engine's https:// address (OpenBao or Vault), which seals TOTP secrets and passkeys. Empty means none: two-factor, recovery codes and passkeys answer \"not available\" (a plan-time warning says so). The token comes from Secret transit_secret_name (key token)."
  type        = string
  default     = ""
  validation {
    condition     = var.transit_addr == "" || startswith(var.transit_addr, "https://")
    error_message = "transit_addr must be an https address (the service refuses any other)."
  }
}

variable "transit_secret_name" {
  description = "DEF-027: the Secret holding the Transit token (key token), mounted at /run/secrets/sigillr-transit. The operator keeps the token fresh in it."
  type        = string
  default     = "sigillr-transit"
}

variable "transit_ca_configmap" {
  description = "DEF-027: a ConfigMap holding the Transit engine's CA certificate (key ca.crt), mounted at /run/sigillr-transit-ca. Empty means the engine's certificate chains to a public CA."
  type        = string
  default     = ""
}

variable "dev_transit" {
  description = "DEF-027, development only (kind, never a real instance): also run the in-memory development OpenBao of deploy/k8s/dev/openbao.yaml and use it as the Transit engine (https://openbao.<namespace>.svc:8201). Its Secrets openbao and sigillr-transit come from the environment. Needs dev_postgres."
  type        = bool
  default     = false
}

variable "openbao" {
  description = "DEF-027 T13: also run OpenBao in the namespace as the Transit engine (deploy/k8s/openbao), unsealed by Oracle's key service through the kms-oci plugin with instance-principal authentication. With transit_addr empty, Sigillr uses it (https://openbao.<namespace>.svc:8200). Initialise it once by hand (docs/guide/running.md). Not with dev_transit."
  type        = bool
  default     = false
}

variable "openbao_oci_kms_key_id" {
  description = "With openbao: the OCI KMS key's OCID that seals OpenBao's root key."
  type        = string
  default     = ""
}

variable "openbao_oci_kms_crypto_endpoint" {
  description = "With openbao: the vault's cryptographic endpoint (https://<id>-crypto.kms.<region>.oraclecloud.com)."
  type        = string
  default     = ""
}

variable "openbao_oci_kms_management_endpoint" {
  description = "With openbao: the vault's management endpoint (https://<id>-management.kms.<region>.oraclecloud.com)."
  type        = string
  default     = ""
}

variable "openbao_platform" {
  description = "With openbao: the nodes' platform, which picks the kms-oci plugin binary's pinned SHA-256: linux/arm64 (default) or linux/amd64."
  type        = string
  default     = "linux/arm64"
  validation {
    condition     = contains(["linux/arm64", "linux/amd64"], var.openbao_platform)
    error_message = "openbao_platform must be linux/arm64 or linux/amd64 (the platforms whose plugin digest is pinned)."
  }
}

variable "openbao_storage_class" {
  description = "With openbao: the storage class of its raft volume (a block volume); empty means the cluster's default."
  type        = string
  default     = ""
}

variable "openbao_storage_size" {
  description = "With openbao: the size of its raft volume (50Gi is the smallest OCI block volume)."
  type        = string
  default     = "50Gi"
}

variable "openbao_tls_secret" {
  description = "With openbao: the TLS Secret (tls.crt, tls.key) of its listener, for the name openbao.<namespace>.svc; its CA goes in ConfigMap transit_ca_configmap."
  type        = string
  default     = "openbao-tls"
}

# FTR-026: the audit store in the namespace (deploy/k8s/audit-store, docs/guide/running.md).
variable "audit_store" {
  description = "Run the audit store in the namespace: versitygw (pinned) on its own volume behind a NetworkPolicy, and the set-up Job that makes its writer and audit-role users and the object-locked bucket (sigillr audit init-bucket) before the server starts. Off (default): the module behaves as before. Needs Secret audit_store_secret_name and Secret sigillr-audit with the endpoint output audit_store_endpoint. Turning it off later fails the plan: the store's volume is never deleted by an apply."
  type        = bool
  default     = false
}

variable "audit_store_secret_name" {
  description = "With audit_store: the Secret holding the store's root credential and the audit role's (root-access-key-id, root-secret-access-key, auditor-access-key-id, auditor-secret-access-key; shape: deploy/k8s/secrets.example.yaml). The server never mounts it."
  type        = string
  default     = "sigillr-audit-store"
}

variable "audit_store_volume_size" {
  description = "With audit_store: the size of the store's volume. Its inodes bound it before its bytes do (docs/guide/sizing.md); the public instance uses 200Gi."
  type        = string
  default     = "50Gi"
}

variable "audit_store_storage_class" {
  description = "With audit_store: the storage class of the store's volume (a block volume, for example oci-bv); empty means the cluster's default."
  type        = string
  default     = ""
}

variable "audit_store_resources" {
  description = "With audit_store: the store container's CPU and memory requests and memory limit (no CPU limit)."
  type = object({
    requests = object({ cpu = string, memory = string })
    limits   = object({ memory = string })
  })
  default = { requests = { cpu = "50m", memory = "64Mi" }, limits = { memory = "256Mi" } }
}

variable "migrate_timeout" {
  description = "How long the apply waits for the migration Job (kubernetes_manifest.migrate) to complete, for example 60m. A full index build of a large registry takes longer than the default 5 minutes of the other manifests."
  type        = string
  default     = "60m"

  validation {
    condition     = can(regex("^[0-9]+[mh]$", var.migrate_timeout))
    error_message = "migrate_timeout is a number followed by m or h, for example 60m."
  }
}

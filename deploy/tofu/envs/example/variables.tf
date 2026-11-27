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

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
  description = "Also run the single-pod PostgreSQL of deploy/k8s/dev (kind only, never a real instance)."
  type        = bool
  default     = false
}

variable "public_origin" {
  description = "The instance's public origin, https://host[:port] (SIGILLR_PUBLIC_ORIGIN, the OIDC issuer). No default: an operator always says which instance it runs."
  type        = string
  validation {
    condition     = can(regex("^https://[a-z0-9.-]+(:[0-9]+)?$", var.public_origin))
    error_message = "public_origin must be https://host[:port] with no path."
  }
}

variable "tls_secret_name" {
  description = "Secret holding tls.crt and tls.key for the public host name."
  type        = string
  default     = "sigillr-tls"
}

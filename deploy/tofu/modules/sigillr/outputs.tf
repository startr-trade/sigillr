output "namespace" {
  description = "Namespace sigillr runs in."
  value       = kubernetes_manifest.namespace.manifest.metadata.name
}

output "service_name" {
  description = "The ClusterIP Service in front of the pod (443 to 8443)."
  value       = kubernetes_manifest.service.manifest.metadata.name
}

output "dns_names" {
  description = "The public and login host names, for the operator's DNS and certificates."
  value = [
    regex("^https://([^:/]+)", var.public_origin)[0],
    regex("^https://([^:/]+)", var.login_origin)[0],
  ]
}

output "generated_secret_name" {
  description = "The Secret holding the keys the module generated; null when nothing is generated."
  value       = local.generate_any ? var.generated_secret_name : null
}

output "registry_allowed_signers" {
  description = "The pinned registry signer lines (public): the generated key's line first, then registry_allowed_signers. Pin the generated key out of band from this."
  value       = local.signers
}

output "two_factor_available" {
  description = "DEF-027: whether a Transit engine is configured (transit_addr or dev_transit), so two-factor, recovery codes and passkeys can work."
  value       = var.transit_addr != "" || var.dev_transit
}

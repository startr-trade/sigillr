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
  description = "DEF-027: whether a Transit engine is configured (transit_addr, openbao or dev_transit), so two-factor, recovery codes and passkeys can work."
  value       = local.transit_addr != ""
}

output "audit_store_endpoint" {
  description = "FTR-026: with audit_store, the store's S3 endpoint inside the cluster, for SIGILLR_AUDIT_S3_ENDPOINT in Secret sigillr-audit; null when off."
  value       = var.audit_store ? "http://sigillr-audit-store.${var.namespace}.svc.cluster.local:7070" : null
}

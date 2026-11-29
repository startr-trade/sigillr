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

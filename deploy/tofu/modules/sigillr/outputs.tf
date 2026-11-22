output "namespace" {
  description = "Namespace sigillr runs in."
  value       = kubernetes_manifest.namespace.manifest.metadata.name
}

output "service_name" {
  description = "The ClusterIP Service in front of the pod (443 to 8443)."
  value       = kubernetes_manifest.service.manifest.metadata.name
}

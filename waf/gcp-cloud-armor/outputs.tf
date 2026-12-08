output "security_policy_name" {
  description = "Name of the Cloud Armor policy."
  value       = google_compute_security_policy.waf.name
}

output "security_policy_self_link" {
  description = "Self link: set this as security_policy on a google_compute_backend_service."
  value       = google_compute_security_policy.waf.self_link
}

output "attach_command" {
  description = "Command to attach the policy to an existing backend service."
  value       = "gcloud compute backend-services update <BACKEND_SERVICE_NAME> --security-policy=${google_compute_security_policy.waf.name} --global --project=${var.project_id}"
}

output "environment_id" {
  description = "Synthetic ID representing the provisioned security environment."
  value       = module.security_environment.environment_id
}

output "provisioned_zones" {
  description = "Zone records modeled by Terraform."
  value       = module.security_environment.zones
}

output "provisioned_service_groups" {
  description = "Service group records modeled by Terraform."
  value       = module.security_environment.service_groups
}

output "provisioned_address_groups" {
  description = "Address group records modeled by Terraform."
  value       = module.security_environment.address_groups
}

output "policy_summary" {
  description = "High-level policy metadata summary."
  value       = module.security_environment.policy_summary
}

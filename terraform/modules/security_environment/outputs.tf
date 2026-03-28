output "environment_id" {
  description = "Synthetic Terraform ID for this environment model."
  value       = terraform_data.environment.id
}

output "zones" {
  description = "Modeled zone objects."
  value = {
    for name, zone in terraform_data.zone :
    name => zone.input
  }
}

output "service_groups" {
  description = "Modeled service group objects."
  value = {
    for name, group in terraform_data.service_group :
    name => group.input
  }
}

output "address_groups" {
  description = "Modeled address group objects."
  value = {
    for name, group in terraform_data.address_group :
    name => group.input
  }
}

output "policy_summary" {
  description = "Environment-level policy metadata and sizing."
  value = {
    environment   = var.environment_name
    default_acl   = var.default_action
    rule_sets     = sort(var.rule_set_names)
    zone_count    = length(var.zones)
    service_count = length(var.service_groups)
    address_count = length(var.address_groups)
    metadata      = var.policy_metadata
  }
}

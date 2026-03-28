terraform {
  required_version = ">= 1.5.0"
}

locals {
  normalized_zones      = sort(distinct(var.zones))
  normalized_rule_sets  = sort(distinct(var.rule_set_names))
  normalized_metadata = merge(
    {
      owner       = "security-engineering"
      managed_by  = "terraform"
      project     = "security-policy-automation-lab"
      default_acl = var.default_action
    },
    var.policy_metadata
  )
}

module "security_environment" {
  source = "./modules/security_environment"

  environment_name = var.environment_name
  default_action   = var.default_action
  zones            = local.normalized_zones
  service_groups   = var.service_groups
  address_groups   = var.address_groups
  rule_set_names   = local.normalized_rule_sets
  policy_metadata  = local.normalized_metadata
}

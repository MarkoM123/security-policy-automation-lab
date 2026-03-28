locals {
  metadata = merge(
    {
      environment = var.environment_name
      default_acl = var.default_action
    },
    var.policy_metadata
  )
}

resource "terraform_data" "environment" {
  input = {
    name            = var.environment_name
    default_action  = var.default_action
    metadata        = local.metadata
    rule_set_count  = length(var.rule_set_names)
    zone_count      = length(var.zones)
    service_groups  = keys(var.service_groups)
    address_groups  = keys(var.address_groups)
  }
}

resource "terraform_data" "zone" {
  for_each = toset(var.zones)
  input = {
    environment = var.environment_name
    zone_name   = each.value
  }
}

resource "terraform_data" "service_group" {
  for_each = var.service_groups
  input = {
    environment = var.environment_name
    group_name  = each.key
    services    = each.value
  }
}

resource "terraform_data" "address_group" {
  for_each = var.address_groups
  input = {
    environment = var.environment_name
    group_name  = each.key
    members     = each.value
  }
}

resource "terraform_data" "rule_set" {
  for_each = toset(var.rule_set_names)
  input = {
    environment = var.environment_name
    rule_set    = each.value
  }
}

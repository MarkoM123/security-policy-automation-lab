variable "environment_name" {
  description = "Security environment name (for example: dev, staging, prod)."
  type        = string
}

variable "default_action" {
  description = "Default policy action for traffic not explicitly matched."
  type        = string
  default     = "deny"
}

variable "zones" {
  description = "Security zones managed for the environment."
  type        = list(string)
}

variable "service_groups" {
  description = "Logical service group to service-name mappings."
  type        = map(list(string))
}

variable "address_groups" {
  description = "Address group to network member mappings."
  type        = map(list(string))
}

variable "rule_set_names" {
  description = "Policy rule sets attached to the environment."
  type        = list(string)
  default = [
    "inbound_rules",
    "outbound_rules",
    "east_west_rules"
  ]
}

variable "policy_metadata" {
  description = "Additional policy metadata labels."
  type        = map(string)
  default     = {}
}

variable "environment_name" {
  description = "Environment name."
  type        = string
}

variable "default_action" {
  description = "Default environment action."
  type        = string
}

variable "zones" {
  description = "Security zones for the environment."
  type        = list(string)
}

variable "service_groups" {
  description = "Service groups and service names."
  type        = map(list(string))
}

variable "address_groups" {
  description = "Address groups and CIDR members."
  type        = map(list(string))
}

variable "rule_set_names" {
  description = "Attached policy rule sets."
  type        = list(string)
}

variable "policy_metadata" {
  description = "Policy labels and metadata."
  type        = map(string)
}

variable "subscription_id" {
  description = "Azure subscription to deploy into."
  type        = string
}

variable "admin_key_sha256" {
  description = "SHA-256 of the developer's admin key, as printed by `agentcollab init`. The key itself never leaves the developer's machine."
  type        = string
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.admin_key_sha256))
    error_message = "Must be 64 lowercase hexadecimal characters."
  }
}

variable "workload" {
  description = "Workload name used in resource names."
  type        = string
  default     = "agentcollab"
}

variable "environment" {
  description = "Environment name used in resource names."
  type        = string
  default     = "dev"
}

variable "location" {
  description = "Azure region."
  type        = string
  default     = "westus2"
}

variable "maximum_instance_count" {
  description = "Upper bound on scale-out. Kept low to cap the cost of abuse."
  type        = number
  default     = 2
}

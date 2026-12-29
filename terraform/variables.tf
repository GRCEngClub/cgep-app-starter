variable "aws_region" {
  type        = string
  description = "AWS region for the starter."
  default     = "us-east-1"
}

variable "offline_plan" {
  type        = bool
  description = "Use placeholder AWS metadata and skip remote checks for credentialless pull-request planning."
  default     = false
}

variable "offline_account_id" {
  type        = string
  description = "Synthetic 12-digit account ID used only by offline plans."
  default     = "123456789012"

  validation {
    condition     = can(regex("^[0-9]{12}$", var.offline_account_id))
    error_message = "offline_account_id must contain 12 digits."
  }
}

variable "offline_availability_zones" {
  type        = list(string)
  description = "Synthetic availability zones used only by offline plans."
  default     = ["offline-a", "offline-b"]

  validation {
    condition     = length(var.offline_availability_zones) >= 2
    error_message = "At least two offline availability zones are required."
  }
}

variable "github_repository" {
  type        = string
  description = "GitHub owner/repository allowed to assume the deployment role, for example OWNER/REPO."

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must be OWNER/REPO."
  }
}

variable "github_owner_id" {
  type        = string
  description = "Numeric GitHub owner ID used in the OIDC subject."

  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "github_owner_id must contain only digits."
  }
}

variable "github_repository_id" {
  type        = string
  description = "Numeric GitHub repository ID used in the OIDC subject."

  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "github_repository_id must contain only digits."
  }
}

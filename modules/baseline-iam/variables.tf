variable "name_prefix" {
  type        = string
  description = "Prefix for IAM group, role and analyzer names, for example \"lz-dev\"."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be 2-31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "password_minimum_length" {
  type        = number
  description = "Minimum IAM user password length. CIS AWS Foundations recommends at least 14."
  default     = 14

  validation {
    condition     = var.password_minimum_length >= 14 && var.password_minimum_length <= 128
    error_message = "password_minimum_length must be between 14 and 128."
  }
}

variable "password_reuse_prevention" {
  type        = number
  description = "Number of previous passwords a user cannot reuse (1-24)."
  default     = 24

  validation {
    condition     = var.password_reuse_prevention >= 1 && var.password_reuse_prevention <= 24
    error_message = "password_reuse_prevention must be between 1 and 24."
  }
}

variable "password_max_age_days" {
  type        = number
  description = "Days before an IAM user password expires. Set 0 to disable expiry (NIST 800-63B prefers no forced rotation when MFA is enforced)."
  default     = 90

  validation {
    condition     = var.password_max_age_days >= 0 && var.password_max_age_days <= 1095
    error_message = "password_max_age_days must be between 0 and 1095."
  }
}

variable "trusted_principal_arns" {
  type        = list(string)
  description = "IAM principals allowed to assume the break-glass and auditor roles (MFA still required). Empty means any principal in this account that has an IAM policy allowing sts:AssumeRole on the role."
  default     = []

  validation {
    condition     = alltrue([for a in var.trusted_principal_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:", a))])
    error_message = "Every trusted_principal_arns entry must be an IAM ARN."
  }
}

variable "role_max_session_duration_seconds" {
  type        = number
  description = "Maximum session length for the break-glass and auditor roles, in seconds (3600-43200). Short sessions limit the damage from a leaked session token."
  default     = 3600

  validation {
    condition     = var.role_max_session_duration_seconds >= 3600 && var.role_max_session_duration_seconds <= 43200
    error_message = "role_max_session_duration_seconds must be between 3600 and 43200."
  }
}

variable "mfa_max_age_seconds" {
  type        = number
  description = "How recently the caller must have authenticated with MFA to assume the break-glass role, in seconds."
  default     = 3600

  validation {
    condition     = var.mfa_max_age_seconds >= 300 && var.mfa_max_age_seconds <= 43200
    error_message = "mfa_max_age_seconds must be between 300 and 43200."
  }
}

variable "enable_access_analyzer" {
  type        = bool
  description = "Create an account-level IAM Access Analyzer that reports resources shared outside the account. It has no charge for external access findings."
  default     = true
}

variable "tags" {
  type        = map(string)
  description = "Tags added to every taggable resource in this module."
  default     = {}
}

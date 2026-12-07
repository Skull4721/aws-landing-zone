variable "name_prefix" {
  type        = string
  description = "Prefix for resource names, for example \"lz-dev\". Also used in the default log bucket name."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be 2-31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "log_bucket_name" {
  type        = string
  description = "Name of the central log bucket. Leave null to use <prefix>-logs-<account id>-<region>, which is globally unique."
  default     = null

  validation {
    condition     = var.log_bucket_name == null || can(regex("^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.log_bucket_name))
    error_message = "log_bucket_name must be a valid S3 bucket name (3-63 lowercase characters)."
  }
}

variable "cloudwatch_log_retention_days" {
  type        = number
  description = "Retention for the CloudTrail CloudWatch Logs group. Must be a value CloudWatch Logs accepts. The S3 copy is kept separately (see log_expiration_days)."
  default     = 90

  validation {
    condition     = contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653], var.cloudwatch_log_retention_days)
    error_message = "cloudwatch_log_retention_days must be one of the values CloudWatch Logs supports (1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653)."
  }
}

variable "glacier_transition_days" {
  type        = number
  description = "Days after which log objects move to S3 Glacier Flexible Retrieval."
  default     = 90

  validation {
    condition     = var.glacier_transition_days >= 1
    error_message = "glacier_transition_days must be at least 1."
  }
}

variable "log_expiration_days" {
  type        = number
  description = "Days after which log objects are deleted. Must be greater than glacier_transition_days."
  default     = 365

  validation {
    condition     = var.log_expiration_days > var.glacier_transition_days
    error_message = "log_expiration_days must be greater than glacier_transition_days."
  }
}

variable "access_log_expiration_days" {
  type        = number
  description = "Days to keep S3 server access logs for the log bucket."
  default     = 90

  validation {
    condition     = var.access_log_expiration_days >= 1
    error_message = "access_log_expiration_days must be at least 1."
  }
}

variable "force_destroy" {
  type        = bool
  description = "Allow terraform destroy to delete the log buckets while they still contain objects. Keep false in production (it acts as deletion protection); true is convenient for short-lived dev accounts."
  default     = false
}

variable "kms_deletion_window_in_days" {
  type        = number
  description = "Waiting period before the log KMS key is deleted after a destroy. 7-30 days; use 30 in production."
  default     = 30

  validation {
    condition     = var.kms_deletion_window_in_days >= 7 && var.kms_deletion_window_in_days <= 30
    error_message = "kms_deletion_window_in_days must be between 7 and 30."
  }
}

variable "alarm_sns_topic_arn" {
  type        = string
  description = "SNS topic that receives the CIS monitoring alarms. Use the alerting module's topic_arn output."

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:[a-z0-9-]+:[0-9]{12}:.+$", var.alarm_sns_topic_arn))
    error_message = "alarm_sns_topic_arn must be an SNS topic ARN."
  }
}

variable "tags" {
  type        = map(string)
  description = "Tags added to every taggable resource in this module."
  default     = {}
}

variable "log_deletion_exempt_principal_arns" {
  type        = list(string)
  description = "IAM principal ARNs (for example the break-glass role) still allowed to delete log objects when force_destroy is false. Empty means nobody can delete them outside the lifecycle rule."
  default     = []

  validation {
    condition     = alltrue([for a in var.log_deletion_exempt_principal_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:", a))])
    error_message = "Every log_deletion_exempt_principal_arns entry must be an IAM ARN."
  }
}

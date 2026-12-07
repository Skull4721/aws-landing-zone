variable "name_prefix" {
  type        = string
  description = "Prefix for resource names, for example \"lz-dev\"."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be 2-31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "enable_s3_account_public_access_block" {
  type        = bool
  description = "Block public access for every S3 bucket in the account, regardless of bucket settings. Turn off only if the account must host a public bucket."
  default     = true
}

variable "ebs_default_kms_key_arn" {
  type        = string
  description = "Customer managed KMS key for default EBS encryption. Null keeps the AWS managed aws/ebs key, which is enough for most accounts."
  default     = null

  validation {
    condition     = var.ebs_default_kms_key_arn == null || can(regex("^arn:aws[a-z-]*:kms:", var.ebs_default_kms_key_arn))
    error_message = "ebs_default_kms_key_arn must be a KMS key ARN or null."
  }
}

variable "monthly_budget_limit_usd" {
  type        = number
  description = "Monthly cost budget in USD. Alerts fire at each percentage in budget_alert_thresholds."

  validation {
    condition     = var.monthly_budget_limit_usd > 0
    error_message = "monthly_budget_limit_usd must be greater than 0."
  }
}

variable "budget_alert_thresholds" {
  type        = list(number)
  description = "Percentages of the monthly budget that trigger an email based on actual spend."
  default     = [80, 100]

  validation {
    condition     = length(var.budget_alert_thresholds) > 0 && alltrue([for t in var.budget_alert_thresholds : t > 0 && t <= 1000])
    error_message = "budget_alert_thresholds needs at least one percentage between 0 and 1000."
  }
}

variable "budget_forecast_alert" {
  type        = bool
  description = "Also email when forecasted spend for the month is above 100% of the budget, so you hear about it before the money is spent."
  default     = true
}

variable "budget_alert_emails" {
  type        = list(string)
  description = "Email addresses that receive budget alerts (1-10). AWS Budgets emails them directly; no subscription confirmation is needed."

  validation {
    condition     = length(var.budget_alert_emails) >= 1 && length(var.budget_alert_emails) <= 10 && alltrue([for e in var.budget_alert_emails : can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", e))])
    error_message = "budget_alert_emails must contain 1-10 valid email addresses."
  }
}

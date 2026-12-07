variable "name_prefix" {
  type        = string
  description = "Prefix for resource names, for example \"lz-dev\"."

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name_prefix))
    error_message = "name_prefix must be 2-31 characters: lowercase letters, digits and hyphens, starting with a letter."
  }
}

variable "enable_guardduty" {
  type        = bool
  description = "Create a GuardDuty detector in this region. Only one detector can exist per account and region."
  default     = true
}

variable "guardduty_finding_publishing_frequency" {
  type        = string
  description = "How often GuardDuty sends updates for existing findings to EventBridge: FIFTEEN_MINUTES, ONE_HOUR or SIX_HOURS. New findings are always sent within about five minutes."
  default     = "FIFTEEN_MINUTES"

  validation {
    condition     = contains(["FIFTEEN_MINUTES", "ONE_HOUR", "SIX_HOURS"], var.guardduty_finding_publishing_frequency)
    error_message = "guardduty_finding_publishing_frequency must be FIFTEEN_MINUTES, ONE_HOUR or SIX_HOURS."
  }
}

variable "enable_security_hub" {
  type        = bool
  description = "Enable AWS Security Hub with the AWS Foundational Security Best Practices standard. Most of its checks need AWS Config recording, so keep enable_config on as well."
  default     = true
}

variable "enable_config" {
  type        = bool
  description = "Enable the AWS Config recorder, delivery channel and managed rules."
  default     = true
}

variable "config_bucket_name" {
  type        = string
  description = "S3 bucket that receives AWS Config snapshots and history (the logging module's log_bucket_name output)."
}

variable "config_s3_key_prefix" {
  type        = string
  description = "Key prefix for AWS Config objects inside config_bucket_name."
  default     = "config"

  validation {
    condition     = can(regex("^[A-Za-z0-9!_.*'()-]+(/[A-Za-z0-9!_.*'()-]+)*$", var.config_s3_key_prefix))
    error_message = "config_s3_key_prefix must be a plain S3 key prefix without leading or trailing slashes."
  }
}

variable "config_kms_key_arn" {
  type        = string
  description = "KMS key ARN AWS Config uses to encrypt delivered objects (the logging module's kms_key_arn output)."
}

variable "config_snapshot_frequency" {
  type        = string
  description = "How often AWS Config delivers a full configuration snapshot to S3."
  default     = "TwentyFour_Hours"

  validation {
    condition     = contains(["One_Hour", "Three_Hours", "Six_Hours", "Twelve_Hours", "TwentyFour_Hours"], var.config_snapshot_frequency)
    error_message = "config_snapshot_frequency must be One_Hour, Three_Hours, Six_Hours, Twelve_Hours or TwentyFour_Hours."
  }
}

variable "config_include_global_resource_types" {
  type        = bool
  description = "Record global resources such as IAM users and roles. Enable it in exactly one region to avoid paying for duplicate configuration items."
  default     = true
}

variable "enable_finding_alerts" {
  type        = bool
  description = "Send high-severity GuardDuty findings to alert_sns_topic_arn through an EventBridge rule."
  default     = false

  validation {
    condition     = !var.enable_finding_alerts || var.alert_sns_topic_arn != null
    error_message = "alert_sns_topic_arn must be set when enable_finding_alerts is true."
  }
}

variable "alert_sns_topic_arn" {
  type        = string
  description = "SNS topic for GuardDuty finding alerts (the alerting module's topic_arn output). Required when enable_finding_alerts is true."
  default     = null
}

variable "finding_alert_min_severity" {
  type        = number
  description = "Lowest GuardDuty severity that triggers an alert. GuardDuty scores findings from 1 to 10; 7 and above is High severity or worse."
  default     = 7

  validation {
    condition     = var.finding_alert_min_severity >= 1 && var.finding_alert_min_severity <= 10
    error_message = "finding_alert_min_severity must be between 1 and 10."
  }
}

variable "tags" {
  type        = map(string)
  description = "Tags added to every taggable resource in this module."
  default     = {}
}

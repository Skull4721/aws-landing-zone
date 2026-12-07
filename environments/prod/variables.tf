variable "aws_region" {
  type        = string
  description = "AWS region for regional services (Config, GuardDuty, Security Hub, VPC). CloudTrail covers all regions."
  default     = "us-east-1"
}

variable "security_alert_emails" {
  type        = list(string)
  description = "Email addresses subscribed to the security alerts SNS topic. Each must confirm the subscription."
}

variable "budget_alert_emails" {
  type        = list(string)
  description = "Email addresses that receive AWS Budgets alerts."
}

variable "monthly_budget_limit_usd" {
  type        = number
  description = "Monthly cost budget for the prod account, in USD."
  default     = 100
}

variable "trusted_principal_arns" {
  type        = list(string)
  description = "IAM principals allowed to assume the break-glass and auditor roles. Empty trusts the account (MFA still required)."
  default     = []
}

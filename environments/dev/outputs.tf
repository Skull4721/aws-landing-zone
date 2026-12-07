output "security_alerts_topic_arn" {
  description = "SNS topic that receives CIS alarms and high-severity GuardDuty findings."
  value       = module.alerting.topic_arn
}

output "log_bucket_name" {
  description = "Central log bucket for CloudTrail and AWS Config."
  value       = module.logging.log_bucket_name
}

output "cloudtrail_arn" {
  description = "ARN of the multi-region trail."
  value       = module.logging.cloudtrail_arn
}

output "cis_alarm_names" {
  description = "CloudWatch alarms for the CIS monitoring checks."
  value       = module.logging.cis_alarm_names
}

output "mfa_enforced_group_name" {
  description = "Add human IAM users to this group."
  value       = module.baseline_iam.mfa_enforced_group_name
}

output "break_glass_role_arn" {
  description = "MFA-protected emergency admin role."
  value       = module.baseline_iam.break_glass_role_arn
}

output "auditor_role_arn" {
  description = "MFA-protected read-only security auditor role."
  value       = module.baseline_iam.auditor_role_arn
}

output "config_rule_names" {
  description = "AWS Config managed rules deployed."
  value       = module.detection.config_rule_names
}

output "vpc_id" {
  description = "ID of the baseline VPC."
  value       = module.network.vpc_id
}

output "private_subnet_ids" {
  description = "Private subnet IDs (no internet egress in dev: NAT is off)."
  value       = module.network.private_subnet_ids
}

output "default_vpc_guidance" {
  description = "Reminder to remove unused default VPCs."
  value       = module.account_guardrails.default_vpc_guidance
}

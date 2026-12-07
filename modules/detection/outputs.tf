output "guardduty_detector_id" {
  description = "ID of the GuardDuty detector, or null when GuardDuty is disabled."
  value       = try(aws_guardduty_detector.this[0].id, null)
}

output "security_hub_standards" {
  description = "ARNs of the Security Hub standards this module subscribed to."
  value       = [for s in aws_securityhub_standards_subscription.fsbp : s.standards_arn]
}

output "config_recorder_name" {
  description = "Name of the AWS Config recorder, or null when Config is disabled."
  value       = try(aws_config_configuration_recorder.this[0].name, null)
}

output "config_rule_names" {
  description = "Names of the AWS managed Config rules deployed."
  value       = sort(keys(aws_config_config_rule.managed))
}

output "finding_alert_rule_name" {
  description = "Name of the EventBridge rule that forwards high-severity GuardDuty findings, or null when disabled."
  value       = try(aws_cloudwatch_event_rule.guardduty_findings[0].name, null)
}

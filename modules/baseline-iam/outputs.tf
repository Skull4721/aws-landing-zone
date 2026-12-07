output "mfa_enforced_group_name" {
  description = "IAM group to add human users to. Members can do nothing except set up MFA until they sign in with MFA."
  value       = aws_iam_group.mfa_enforced.name
}

output "enforce_mfa_policy_arn" {
  description = "ARN of the MFA enforcement policy, for attaching to other groups."
  value       = aws_iam_policy.enforce_mfa.arn
}

output "break_glass_role_arn" {
  description = "ARN of the MFA-protected break-glass administrator role."
  value       = aws_iam_role.break_glass.arn
}

output "auditor_role_arn" {
  description = "ARN of the MFA-protected read-only security auditor role."
  value       = aws_iam_role.auditor.arn
}

output "access_analyzer_arn" {
  description = "ARN of the IAM Access Analyzer, or null when disabled."
  value       = try(aws_accessanalyzer_analyzer.this[0].arn, null)
}

output "s3_account_public_access_block_enabled" {
  description = "True when the account-level S3 public access block is managed by this module."
  value       = length(aws_s3_account_public_access_block.this) == 1
}

output "ebs_encryption_by_default" {
  description = "Whether EBS encryption by default is enabled in this region."
  value       = aws_ebs_encryption_by_default.this.enabled
}

output "budget_name" {
  description = "Name of the monthly cost budget."
  value       = aws_budgets_budget.monthly.name
}

output "default_vpc_guidance" {
  description = "Reminder about the default VPC, which this baseline does not delete."
  value       = "Default VPCs are left in place. Delete unused ones in every region (see modules/account-guardrails/README.md) so nothing is launched into a VPC with public subnets by accident."
}
